//! Zero-dep tests for:
//! - RFC 6455 WebSocket SHA-1 accept key vector, framing, masking enforcement, and live `flow serve --ws-fn`
//! - Explicit FLB2 & trace ABI migration diagnostics
//! - Slim-vs-full feature auto-detection hints (no false positives on pure std/ai & std/http helpers)
//! - Clean `--features crypto` opt-in guard in default slim builds

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::flb::{decode_flb, encode_flb};
use flow::loader::load_program;
use flow::server::{serve_flb, ServeConfig};
use flow::stdlib_ext::{format_feature_install_hint, missing_features_for_builtins};
use flow::trace::TraceReplayer;
use flow::ws::{compute_accept_key, read_ws_frame, write_ws_frame, WsOpcode};

#[test]
fn test_rfc6455_accept_key_vector() {
    // Official RFC 6455 §1.3 / §4.2.2 example vector.
    assert_eq!(
        compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[test]
fn test_ws_frame_roundtrip_and_unmasked_rejection() {
    let mut wire = Vec::new();
    let msg = "hello-ws-".repeat(20); // 180 bytes -> exercises 16-bit extended length!
    write_ws_frame(&mut wire, WsOpcode::Text, msg.as_bytes(), Some([0x12, 0x34, 0x56, 0x78])).unwrap();

    let mut cur = std::io::Cursor::new(&wire);
    let f = read_ws_frame(&mut cur, 1024, true).unwrap();
    assert!(f.fin);
    assert_eq!(f.opcode, WsOpcode::Text);
    assert_eq!(String::from_utf8(f.payload).unwrap(), msg);

    // Server must reject unmasked client frames per RFC 6455 §5.1.
    let mut unmasked = Vec::new();
    write_ws_frame(&mut unmasked, WsOpcode::Text, b"hi", None).unwrap();
    let mut cur2 = std::io::Cursor::new(&unmasked);
    let err = read_ws_frame(&mut cur2, 1024, true).unwrap_err();
    assert!(err.message.contains("masked"), "got: {}", err);
}

#[test]
fn test_flow_serve_websocket_upgrade_ping_echo_close() {
    let src = r#"
import "std/map"
fn handle(req: HttpReq) -> HttpResp {
  let h: Map<String, String> = map_new()
  HttpResp { status: 200, headers: h, body: "http-ok" }
}
fn ws_echo(msg: String) -> String {
  "echo:" + msg
}
"#;
    let prog = load_program(src, "ws_srv.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let mut rnames: Vec<String> = checker.record_fields.keys().cloned().collect();
    rnames.sort();
    let req_tid = rnames.iter().position(|n| n == "HttpReq").unwrap_or(0) as u32;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    let flb = encode_flb(&module, "{}", 0).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let (tx, rx) = mpsc::channel();
    let srv_thread = thread::spawn(move || {
        let cfg = ServeConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            max_conns: 4,
            workers: 2,
            max_body_bytes: 1024,
            header_timeout_ms: 2000,
            body_timeout_ms: 2000,
            rate_limit_rps: None,
            keep_alive: true,
            tls_cert: None,
            tls_key: None,
            max_steps: Some(5000),
            max_mem_mb: Some(16),
            timeout_ms: Some(2000),
            policy: CapabilityPolicy::deny_all(),
            record_failures_dir: None,
            access_logs: false,
            handler_name: "handle".to_string(),
            ws_handler_name: Some("ws_echo".to_string()),
        };
        serve_flb(flb, req_tid, cfg, stop_c, |addr| {
            let _ = tx.send(addr);
        })
        .unwrap();
    });
    let addr = rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let upgrade = "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    s.write_all(upgrade.as_bytes()).unwrap();
    s.flush().unwrap();

    let mut br = BufReader::new(s.try_clone().unwrap());
    let mut head = String::new();
    loop {
        let mut line = String::new();
        let n = br.read_line(&mut line).unwrap();
        if n == 0 || line == "\r\n" {
            break;
        }
        head.push_str(&line);
    }
    assert!(head.starts_with("HTTP/1.1 101"), "expected 101, got:\n{}", head);
    assert!(head.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), "bad accept key:\n{}", head);

    // Ping -> Pong
    write_ws_frame(&mut s, WsOpcode::Ping, b"ping1", Some([1, 2, 3, 4])).unwrap();
    let pong = read_ws_frame(&mut br, 1024, false).unwrap();
    assert_eq!(pong.opcode, WsOpcode::Pong);
    assert_eq!(pong.payload, b"ping1");

    // Text -> Flow ws_echo
    write_ws_frame(&mut s, WsOpcode::Text, b"flow", Some([9, 8, 7, 6])).unwrap();
    let reply = read_ws_frame(&mut br, 1024, false).unwrap();
    assert_eq!(reply.opcode, WsOpcode::Text);
    assert_eq!(String::from_utf8(reply.payload).unwrap(), "echo:flow");

    // Close handshake
    write_ws_frame(&mut s, WsOpcode::Close, &[], Some([5, 5, 5, 5])).unwrap();
    let close = read_ws_frame(&mut br, 1024, false).unwrap();
    assert_eq!(close.opcode, WsOpcode::Close);

    // Verify regular HTTP still works cleanly.
    let mut hconn = TcpStream::connect(addr).unwrap();
    hconn.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
    let mut hresp = String::new();
    hconn.read_to_string(&mut hresp).unwrap();
    assert!(hresp.starts_with("HTTP/1.1 200 OK") && hresp.ends_with("http-ok"));

    stop.store(true, Ordering::Relaxed);
    srv_thread.join().unwrap();
}

#[test]
fn test_versioned_flb_and_trace_abi_migration_diagnostics() {
    let e_flb1 = decode_flb(b"FLB1\x01\x00").unwrap_err();
    assert!(e_flb1.contains("FLB1") && e_flb1.contains("Migration:"), "got: {}", e_flb1);

    let e_flb_future = decode_flb(b"FLB2\x63\x00").unwrap_err();
    assert!(e_flb_future.contains("99") && e_flb_future.contains("Upgrade"), "got: {}", e_flb_future);

    let e_tr0 = TraceReplayer::from_json("{\"schema_version\":0,\"events\":[]}").unwrap_err();
    assert!(e_tr0.contains("schema_version 0") && e_tr0.contains("Migration:"), "got: {}", e_tr0);

    let e_tr99 = TraceReplayer::from_json("{\"schema_version\":99,\"events\":[]}").unwrap_err();
    assert!(e_tr99.contains("99") && e_tr99.contains("Upgrade"), "got: {}", e_tr99);

    let e_tr_none = TraceReplayer::from_json("{\"events\":[]}").unwrap_err();
    assert!(e_tr_none.contains("missing 'schema_version'"), "got: {}", e_tr_none);
}

#[test]
fn test_slim_vs_full_feature_auto_detection_hints() {
    let pure_only = vec!["cosine_similarity".to_string(), "resp_json".to_string(), "resp_sse".to_string()];
    assert!(missing_features_for_builtins(&pure_only).is_empty(), "pure helpers must never report missing features");

    #[cfg(not(feature = "http"))]
    {
        let native = vec!["http_get".to_string(), "wasm_call_f64_list".to_string()];
        let miss = missing_features_for_builtins(&native);
        assert_eq!(miss, vec!["http", "wasm"]);
        let hint = format_feature_install_hint(&miss);
        assert!(hint.contains("FLOW_VARIANT=\"full\"") && hint.contains("--features http,wasm"), "got: {}", hint);
    }
    #[cfg(feature = "http")]
    {
        let _ = format_feature_install_hint(&[]);
    }
}

#[cfg(not(feature = "crypto"))]
#[test]
fn test_crypto_signing_reports_actionable_feature_hint_in_slim_build() {
    let err = flow::flb::ed25519_keygen().unwrap_err();
    assert!(err.contains("--features crypto"), "got: {}", err);
}

#[test]
fn test_ws_strict_base64_key_and_close_codes() {
    use std::collections::BTreeMap;
    use flow::ws::validate_ws_upgrade_headers;

    // Non-zero trailing padding bits in base64 key must be rejected!
    let mut h = BTreeMap::new();
    h.insert("upgrade".to_string(), "websocket".to_string());
    h.insert("connection".to_string(), "Upgrade".to_string());
    h.insert("sec-websocket-version".to_string(), "13".to_string());
    h.insert("sec-websocket-key".to_string(), "dGhlIHNhbXBsZSBub25jZR==".to_string()); // 'R' = 17, low 4 bits != 0
    assert!(validate_ws_upgrade_headers("GET", &h).is_err());

    // Invalid UTF-8 in single-frame Text returns RFC 6455 close code 1007.
    let mut bad_utf8 = Vec::new();
    write_ws_frame(&mut bad_utf8, WsOpcode::Text, &[0xff, 0xfe], Some([1, 2, 3, 4])).unwrap();
    let err = read_ws_frame(&mut std::io::Cursor::new(&bad_utf8), 1024, true).unwrap_err();
    assert_eq!(err.close_code, 1007, "got: {:?}", err);

    // Oversized frame returns RFC 6455 close code 1009.
    let mut too_big = Vec::new();
    write_ws_frame(&mut too_big, WsOpcode::Text, b"0123456789", Some([1, 2, 3, 4])).unwrap();
    let err2 = read_ws_frame(&mut std::io::Cursor::new(&too_big), 4, true).unwrap_err();
    assert_eq!(err2.close_code, 1009, "got: {:?}", err2);

    // Unmasked client frame returns RFC 6455 close code 1002.
    let mut unmasked = Vec::new();
    write_ws_frame(&mut unmasked, WsOpcode::Text, b"hi", None).unwrap();
    let err3 = read_ws_frame(&mut std::io::Cursor::new(&unmasked), 1024, true).unwrap_err();
    assert_eq!(err3.close_code, 1002, "got: {:?}", err3);
}

#[test]
fn test_ws_fragmented_message_assembly_and_startup_handler_check() {
    let src = r#"
import "std/map"
fn handle(req: HttpReq) -> HttpResp {
  let h: Map<String, String> = map_new()
  HttpResp { status: 200, headers: h, body: "ok" }
}
fn ws_echo(msg: String) -> String {
  "frag:" + msg
}
"#;
    let prog = load_program(src, "ws_frag.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let mut rnames: Vec<String> = checker.record_fields.keys().cloned().collect();
    rnames.sort();
    let req_tid = rnames.iter().position(|n| n == "HttpReq").unwrap_or(0) as u32;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    let flb = encode_flb(&module, "{}", 0).unwrap();

    // Missing handler must fail fast at startup!
    let bad_cfg = ServeConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        max_conns: 4,
        workers: 1,
        max_body_bytes: 1024,
        header_timeout_ms: 1000,
        body_timeout_ms: 1000,
        rate_limit_rps: None,
        keep_alive: true,
        tls_cert: None,
        tls_key: None,
        max_steps: None,
        max_mem_mb: None,
        timeout_ms: None,
        policy: CapabilityPolicy::deny_all(),
        record_failures_dir: None,
        access_logs: false,
        handler_name: "does_not_exist".to_string(),
        ws_handler_name: None,
    };
    let startup_err = serve_flb(flb.clone(), req_tid, bad_cfg, Arc::new(AtomicBool::new(false)), |_| {}).unwrap_err();
    assert!(startup_err.contains("does_not_exist"), "got: {}", startup_err);

    // Valid fragmented text message ("hel" + "lo") reassembles cleanly!
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let (tx, rx) = mpsc::channel();
    let jh = thread::spawn(move || {
        let cfg = ServeConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            max_conns: 4,
            workers: 2,
            max_body_bytes: 1024,
            header_timeout_ms: 2000,
            body_timeout_ms: 2000,
            rate_limit_rps: None,
            keep_alive: true,
            tls_cert: None,
            tls_key: None,
            max_steps: Some(5000),
            max_mem_mb: Some(16),
            timeout_ms: Some(2000),
            policy: CapabilityPolicy::deny_all(),
            record_failures_dir: None,
            access_logs: false,
            handler_name: "handle".to_string(),
            ws_handler_name: Some("ws_echo".to_string()),
        };
        serve_flb(flb, req_tid, cfg, stop_c, |addr| { let _ = tx.send(addr); }).unwrap();
    });
    let addr = rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
    s.flush().unwrap();
    let mut br = BufReader::new(s.try_clone().unwrap());
    loop {
        let mut line = String::new();
        if br.read_line(&mut line).unwrap() == 0 || line == "\r\n" { break; }
    }
    // Send fin=0 Text "hel", then fin=1 Continuation "lo" (both masked).
    let mask = [0x01u8, 0x02, 0x03, 0x04];
    let mut raw = vec![0x01, 0x83, mask[0], mask[1], mask[2], mask[3]];
    for (i, &b) in b"hel".iter().enumerate() { raw.push(b ^ mask[i & 3]); }
    raw.extend_from_slice(&[0x80, 0x82, mask[0], mask[1], mask[2], mask[3]]);
    for (i, &b) in b"lo".iter().enumerate() { raw.push(b ^ mask[i & 3]); }
    s.write_all(&raw).unwrap();
    s.flush().unwrap();

    let reply = read_ws_frame(&mut br, 1024, false).unwrap();
    assert_eq!(String::from_utf8(reply.payload).unwrap(), "frag:hello");
    write_ws_frame(&mut s, WsOpcode::Close, &[], Some([1, 1, 1, 1])).unwrap();

    stop.store(true, Ordering::Relaxed);
    jh.join().unwrap();
}

#[test]
fn test_wsmsg_auto_tainted_cors_crlf_and_human_feature_hint() {
    // WsMsg parameter is auto-tainted in T025.
    let ws_sqli = r#"
import "std/sqlite"
fn ws_handle(msg: WsMsg) -> String {
  let _ = db_exec("app.db", msg.text)
  "ok"
}
"#;
    let prog = load_program(ws_sqli, "ws_sqli.fl").unwrap();
    let mut checker = TypeChecker::new();
    let err = checker.check(&prog).expect_err("expected T025 for untrusted msg.text in db_exec");
    assert_eq!(err.code, "T025");

    // resp_with_cors strips CR/LF from allow_origin directly.
    let src = r#"
import "std/http"
import "std/map"
let r = resp_text(200, "ok") |> resp_with_cors("https://ok.com\r\nX-Evil: 1")
print(match map_get(r.headers, "Access-Control-Allow-Origin") {
  Ok(v) => v
  Err(_) => ""
})
"#;
    let p2 = load_program(src, "cors_crlf.fl").unwrap();
    let mut c2 = TypeChecker::new();
    c2.check(&p2).unwrap();
    let m2 = BytecodeCompiler::new(c2.variant_infos, c2.record_fields).compile(&p2);
    let mut out = Vec::new();
    let mut vm = flow::vm::FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.run(&m2).unwrap();
    let s = String::from_utf8(out).unwrap();
    assert!(!s.contains('\r') && s.trim() == "https://ok.comX-Evil: 1", "got: {:?}", s);

    // Human `flow verify` prints slim-vs-full hint when missing feature builtins are called.
    #[cfg(not(feature = "http"))]
    {
        let dir = std::env::temp_dir().join("flow_v15_hint_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("net.fl");
        std::fs::write(&f, "import \"std/http\"\nlet _ = http_get(\"https://example.com\")\n").unwrap();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_flow"))
            .args(["verify", f.to_str().unwrap()])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("Hint:") && stdout.contains("http"), "got:\n{}", stdout);
    }

    // http_batch respects VirtualEnv mocks without network.
    let bsrc = r#"
import "std/http"
import "std/map"
let res = http_batch(["https://mock.local/a"], 2)
print(match res {
  Ok(xs) => match map_get(xs[0], "body") {
    Ok(v) => v
    Err(_) => "err"
  }
  Err(e) => e
})
"#;
    let bp = load_program(bsrc, "batch_venv.fl").unwrap();
    let mut bc = TypeChecker::new();
    bc.check(&bp).unwrap();
    let mut names: Vec<String> = bc.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    names.sort();
    names.dedup();
    let rtid = names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let bm = BytecodeCompiler::new(bc.variant_infos, bc.record_fields).compile(&bp);
    let mut bout = Vec::new();
    let mut bvm = flow::vm::FlowVM::new(CapabilityPolicy::deny_all(), &mut bout);
    bvm.result_type_id = rtid;
    let mut venv = flow::vm::VirtualEnv::default();
    venv.http.insert("https://mock.local/a".to_string(), "mocked-a".to_string());
    bvm.virtual_env = Some(venv);
    bvm.run(&bm).unwrap();
    assert_eq!(String::from_utf8(bout).unwrap().trim(), "mocked-a");
}
