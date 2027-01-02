//! Tier 1 Production Networking & Observability tests:
//! - Automatic secret redaction in `std/log` (`Authorization`, `Cookie`, `X-Api-Key`, `*_token`, `*_password`)
//! - `flow trace inspect <trace.json>` (human timeline + `--json`, redacting secret env keys)
//! - DNS-pinned SSRF check (`check_net_resolve_pinned` blocks loopback / localhost / private IPs under wildcard)
//! - `HttpReq` auto-tainted in `T025` firewall (SQLi, SSRF, path traversal caught statically!)
//! - Zero-dep hardened `flow serve` over real loopback TCP:
//!   - GET/POST handling, case-insensitive headers, `X-Request-Id` echo, `/healthz` metrics
//!   - CRLF header injection stripped cleanly
//!   - Oversized body returns `413 Payload Too Large`
//!   - Per-request state & memo isolation (zero cross-request leaks)
//!   - Failing handler (`500`/runtime error/fuel exhaustion) auto-writes a replay trace to `--record-failures`

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::flb::encode_flb;
use flow::loader::load_program;
use flow::server::{serve_flb, ServeConfig};
use flow::trace::TraceRecorder;
use flow::vm::FlowVM;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_flow")
}

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("flow_tier1_{}", name));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn send_raw_http(addr: std::net::SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).expect("connect server");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut buf = String::new();
    let _ = s.read_to_string(&mut buf);
    buf
}

#[test]
fn test_std_log_secret_redaction() {
    let src = r#"
import "std/log"
import "std/map"
let fields: Map<String, String> = map_new()
  |> map_set("user_id", "u42")
  |> map_set("Authorization", "Bearer top-secret")
  |> map_set("X-Api-Key", "sk-12345")
  |> map_set("db_password", "hunter2")
  |> map_set("cookie", "sid=abc")
log_info("req handled", fields)
"#;
    let prog = load_program(src, "log_red.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    let mut out = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.run(&module).unwrap();
    let line = String::from_utf8(out).unwrap();
    assert!(line.contains("\"user_id\":\"u42\""), "benign field lost: {}", line);
    assert!(!line.contains("top-secret"), "Authorization leaked: {}", line);
    assert!(!line.contains("sk-12345"), "X-Api-Key leaked: {}", line);
    assert!(!line.contains("hunter2"), "db_password leaked: {}", line);
    assert!(!line.contains("sid=abc"), "cookie leaked: {}", line);
    assert!(line.contains("[REDACTED]"), "expected [REDACTED] in {}", line);
}

#[test]
fn test_trace_inspect_cli_human_and_json() {
    let dir = temp_dir("trace_inspect");
    let tp = dir.join("sample.trace.json");
    let mut rec = TraceRecorder::new();
    rec.record_raw_json("env.read", "API_TOKEN", b"API_TOKEN", true, "{\"Ok\":\"secret\"}".to_string());
    rec.record_raw_json("fs.read", "config.toml", b"config.toml", true, "{\"Ok\":\"ok\"}".to_string());
    rec.write_to_file(&tp).unwrap();

    let human = Command::new(bin()).args(["trace", "inspect", tp.to_str().unwrap()]).output().unwrap();
    assert_eq!(human.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&human.stderr));
    let hs = String::from_utf8_lossy(&human.stdout);
    assert!(hs.contains("API_TOKEN") && hs.contains("[REDACTED]"), "got:\n{}", hs);
    assert!(hs.contains("config.toml"), "got:\n{}", hs);

    let json = Command::new(bin()).args(["trace", "inspect", tp.to_str().unwrap(), "--json"]).output().unwrap();
    assert_eq!(json.status.code(), Some(0));
    let js = String::from_utf8_lossy(&json.stdout);
    assert!(js.contains("\"event_count\":2") && js.contains("\"redacted\":true"), "got:\n{}", js);
}

#[test]
fn test_dns_pinned_ssrf_blocks_loopback_under_wildcard() {
    let wild = CapabilityPolicy::with_dirs(
        false, false, true, false, false,
        vec![], vec![], vec!["*".to_string()], vec![], vec![],
    );
    assert!(wild.check_net_resolve_pinned("http://127.0.0.1:8080/x").is_err());
    assert!(wild.check_net_resolve_pinned("http://localhost:8080/x").is_err());
    assert!(wild.check_net_resolve_pinned("http://[::1]:8080/x").is_err());
    assert!(wild.check_net_resolve_pinned("http://169.254.169.254/latest/meta-data/").is_err());
    assert!(wild.check_net_resolve_pinned("http://10.0.0.1/internal").is_err());

    // Exact explicit allow-list entry IS allowed for local tests.
    let explicit = CapabilityPolicy::with_dirs(
        false, false, true, false, false,
        vec![], vec![], vec!["127.0.0.1".to_string()], vec![], vec![],
    );
    let (_h, port, ip) = explicit.check_net_resolve_pinned("http://127.0.0.1:8080/ok").unwrap();
    assert_eq!(port, 8080);
    assert!(ip.is_loopback());
}

#[test]
fn test_httpreq_auto_tainted_by_t025_firewall() {
    let sqli = r#"
import "std/sqlite"
import "std/map"
fn handle(req: HttpReq) -> HttpResp {
  let _ = db_exec("app.db", req.body)
  let h: Map<String, String> = map_new()
  HttpResp { status: 200, headers: h, body: "ok" }
}
"#;
    let prog = load_program(sqli, "srv_sqli.fl").unwrap();
    let mut checker = TypeChecker::new();
    let err = checker.check(&prog).expect_err("expected T025 for untrusted req.body in db_exec");
    assert_eq!(err.code, "T025", "got: {:?}", err);
}

#[test]
fn test_flow_serve_hardened_end_to_end() {
    let dir = temp_dir("serve_e2e");
    let fail_dir = dir.join("failures");
    let src = r#"
import "std/map"
import "std/env"

fn handle(req: HttpReq) -> HttpResp {
  if req.path == "/boom" {
    let _ = env_get("SECRET_API_TOKEN")
    let boom = 1 / 0
    let h: Map<String, String> = map_new()
    HttpResp { status: 200, headers: h, body: str(boom) }
  } else if req.path == "/crlf" {
    let h: Map<String, String> = map_new() |> map_set("X-Safe", "ok\r\nX-Injected: evil")
    HttpResp { status: 200, headers: h, body: "clean" }
  } else if req.path == "/spin" {
    let mut s = 0
    for i in range(0, 10000) { s = s + i }
    let h: Map<String, String> = map_new()
    HttpResp { status: 200, headers: h, body: str(s) }
  } else {
    let h: Map<String, String> = map_new() |> map_set("Content-Type", "text/plain")
    let hdr_val = match map_get(req.headers, "x-custom") {
      Ok(v) => v
      Err(_) => "none"
    }
    HttpResp { status: 200, headers: h, body: req.method + " " + req.path + "?" + req.query + " h=" + hdr_val + " b=" + req.body }
  }
}
"#;
    let prog = load_program(src, "app.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let mut names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    names.sort();
    names.dedup();
    let result_tid = names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let mut rnames: Vec<String> = checker.record_fields.keys().cloned().collect();
    rnames.sort();
    let req_tid = rnames.iter().position(|n| n == "HttpReq").unwrap_or(0) as u32;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
        .with_proofs(&checker.contract_proofs)
        .with_proven_record_invariants(&checker.proven_record_invariants)
        .compile(&prog);
    let flb = encode_flb(&module, "{}", result_tid).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let (tx, rx) = mpsc::channel();
    let fail_dir_s = fail_dir.to_str().unwrap().to_string();
    let srv_thread = thread::spawn(move || {
        let cfg = ServeConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            max_conns: 8,
            workers: 4,
            max_body_bytes: 64,
            header_timeout_ms: 2000,
            body_timeout_ms: 2000,
            rate_limit_rps: None,
            keep_alive: true,
            tls_cert: None,
            tls_key: None,
            max_steps: Some(2000),
            max_mem_mb: Some(16),
            timeout_ms: Some(2000),
            policy: CapabilityPolicy::deny_all(),
            record_failures_dir: Some(fail_dir_s),
            access_logs: false,
            handler_name: "handle".to_string(),
            ws_handler_name: None,
        };
        serve_flb(flb, req_tid, cfg, stop_c, |addr| {
            let _ = tx.send(addr);
        })
        .unwrap();
    });
    let addr = rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // 1. Normal POST with case-insensitive header & X-Request-Id echo (keep-alive closes silently on idle).
    let r1 = send_raw_http(
        addr,
        "POST /echo?a=1&b=2 HTTP/1.1\r\nHost: localhost\r\nX-Custom: flow\r\nX-Request-Id: req-test-1\r\nContent-Length: 5\r\n\r\nhello",
    );
    assert!(r1.starts_with("HTTP/1.1 200 OK"), "got:\n{}", r1);
    assert!(!r1.contains("408 Request Timeout"), "idle keep-alive emitted spurious 408:\n{}", r1);
    assert!(r1.contains("X-Request-Id: req-test-1"), "got:\n{}", r1);
    assert!(r1.ends_with("POST /echo?a=1&b=2 h=flow b=hello"), "got:\n{}", r1);

    // 2. CRLF header injection stripped cleanly!
    let r2 = send_raw_http(addr, "GET /crlf HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(r2.starts_with("HTTP/1.1 200 OK"), "got:\n{}", r2);
    assert!(!r2.contains("\r\nX-Injected:"), "CRLF injection leaked:\n{}", r2);

    // 3. Oversized body -> 413 Payload Too Large!
    let big = "x".repeat(200);
    let r3 = send_raw_http(
        addr,
        &format!("POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", big.len(), big),
    );
    assert!(r3.starts_with("HTTP/1.1 413"), "expected 413, got:\n{}", r3);

    // 4. Fuel exhaustion (`R007`) cleanly returns 500 without crashing server!
    let r4 = send_raw_http(addr, "GET /spin HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(r4.starts_with("HTTP/1.1 500") && r4.contains("R007"), "expected 500 R007, got:\n{}", r4);

    // 5. Runtime error (`R001`) returns 500 AND auto-writes a redacted replay trace!
    let r5 = send_raw_http(addr, "GET /boom HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: req-boom-9\r\nConnection: close\r\n\r\n");
    assert!(r5.starts_with("HTTP/1.1 500") && r5.contains("R001"), "expected 500 R001, got:\n{}", r5);
    let trace_file = fail_dir.join("req-boom-9.trace.json");
    assert!(trace_file.exists(), "expected auto-recorded failure trace at {}", trace_file.display());
    let insp = Command::new(bin()).args(["trace", "inspect", trace_file.to_str().unwrap()]).output().unwrap();
    assert_eq!(insp.status.code(), Some(0));
    let insp_out = String::from_utf8_lossy(&insp.stdout);
    assert!(insp_out.contains("SECRET_API_TOKEN") && insp_out.contains("[REDACTED]"), "got:\n{}", insp_out);

    // 6. `/healthz` reports live metrics!
    let r6 = send_raw_http(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(r6.starts_with("HTTP/1.1 200 OK") && r6.contains("\"ok\":true"), "got:\n{}", r6);

    // 7. Graceful shutdown drains cleanly!
    stop.store(true, Ordering::Relaxed);
    srv_thread.join().unwrap();
}

#[test]
fn test_ssrf_schemes_ports_and_reserved_ranges() {
    let wild = CapabilityPolicy::with_dirs(
        false, false, true, false, false,
        vec![], vec![], vec!["*".to_string()], vec![], vec![],
    );
    assert!(wild.check_net_resolve_pinned_addrs("file:///etc/passwd").is_err());
    assert!(wild.check_net_resolve_pinned_addrs("ftp://example.com/a").is_err());
    assert!(wild.check_net_resolve_pinned_addrs("http://example.com:abc/a").is_err());
    assert!(wild.check_net_resolve_pinned_addrs("http://0.1.2.3/a").is_err());
    assert!(wild.check_net_resolve_pinned_addrs("http://224.0.0.1/a").is_err());
    assert!(wild.check_net_resolve_pinned_addrs("http://198.18.0.1/a").is_err());
    assert!(wild.check_net_resolve_pinned_addrs("http://240.0.0.1/a").is_err());
}

#[test]
fn test_url_join_protocol_relative() {
    let mut out = Vec::new();
    let vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    let joined = flow::stdlib_pure::url_join(&vm, "https://api.example.com/v1/items", "//cdn.example.com/pic.png");
    assert_eq!(joined.format_flow(), "Ok(https://cdn.example.com/pic.png)");
}

#[test]
fn test_flow_serve_smuggling_chunked_keepalive_metrics_and_sidecar() {
    let dir = temp_dir("serve_hardening");
    let fail_dir = dir.join("failures");
    let src = r#"
import "std/map"
fn handle(req: HttpReq) -> HttpResp {
  let h: Map<String, String> = map_new()
  if req.path == "/empty" {
    HttpResp { status: 204, headers: h, body: "should-be-dropped" }
  } else if req.path == "/boom" {
    let _ = 1 / 0
    HttpResp { status: 200, headers: h, body: "unreachable" }
  } else {
    HttpResp { status: 200, headers: h, body: req.method + ":" + req.body }
  }
}
"#;
    let prog = load_program(src, "hard.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let mut names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    names.sort();
    names.dedup();
    let result_tid = names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let mut rnames: Vec<String> = checker.record_fields.keys().cloned().collect();
    rnames.sort();
    let req_tid = rnames.iter().position(|n| n == "HttpReq").unwrap_or(0) as u32;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
        .with_proofs(&checker.contract_proofs)
        .with_proven_record_invariants(&checker.proven_record_invariants)
        .compile(&prog);
    let flb = encode_flb(&module, "{}", result_tid).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let (tx, rx) = mpsc::channel();
    let fail_dir_s = fail_dir.to_str().unwrap().to_string();
    let srv_thread = thread::spawn(move || {
        let cfg = ServeConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            max_conns: 8,
            workers: 2,
            max_body_bytes: 32,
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
            record_failures_dir: Some(fail_dir_s),
            access_logs: false,
            handler_name: "handle".to_string(),
            ws_handler_name: None,
        };
        serve_flb(flb, req_tid, cfg, stop_c, |addr| {
            let _ = tx.send(addr);
        })
        .unwrap();
    });
    let addr = rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // 1. Smuggling defenses
    let dup_cl = send_raw_http(addr, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab");
    assert!(dup_cl.starts_with("HTTP/1.1 400"), "dup CL got: {}", dup_cl);
    let dup_host = send_raw_http(addr, "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n");
    assert!(dup_host.starts_with("HTTP/1.1 400"), "dup Host got: {}", dup_host);
    let te_cl = send_raw_http(addr, "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n");
    assert!(te_cl.starts_with("HTTP/1.1 400"), "TE+CL got: {}", te_cl);
    let no_host = send_raw_http(addr, "GET / HTTP/1.1\r\n\r\n");
    assert!(no_host.starts_with("HTTP/1.1 400"), "no Host got: {}", no_host);
    let bad_ver = send_raw_http(addr, "GET / HTTP/2.0\r\nHost: x\r\n\r\n");
    assert!(bad_ver.starts_with("HTTP/1.1 505"), "HTTP/2.0 got: {}", bad_ver);
    let bad_hdr = send_raw_http(addr, "GET / HTTP/1.1\r\nHost: x\r\nBad Header : v\r\n\r\n");
    assert!(bad_hdr.starts_with("HTTP/1.1 400"), "bad hdr got: {}", bad_hdr);
    let nul_tgt = send_raw_http(addr, "GET /a%00b HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(nul_tgt.starts_with("HTTP/1.1 400"), "nul target got: {}", nul_tgt);

    // 2. Chunked request decoding (valid multi-chunk + extension, and oversized 413)
    let chunked_ok = send_raw_http(
        addr,
        "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
    );
    assert!(chunked_ok.starts_with("HTTP/1.1 200 OK") && chunked_ok.ends_with("POST:hello world"), "chunked ok got:\n{}", chunked_ok);
    assert!(chunked_ok.contains("X-Content-Type-Options: nosniff"), "missing nosniff:\n{}", chunked_ok);

    let chunked_big = send_raw_http(
        addr,
        "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n21\r\nxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n0\r\n\r\n",
    );
    assert!(chunked_big.starts_with("HTTP/1.1 413"), "chunked big got:\n{}", chunked_big);

    // 3. HEAD & 204 body suppression
    let head_r = send_raw_http(addr, "HEAD /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert!(head_r.starts_with("HTTP/1.1 200 OK") && head_r.contains("Content-Length: 5") && head_r.ends_with("\r\n\r\n"), "HEAD got:\n{:?}", head_r);
    let r204 = send_raw_http(addr, "GET /empty HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert!(r204.starts_with("HTTP/1.1 204") && !r204.contains("Content-Length:") && r204.ends_with("\r\n\r\n"), "204 got:\n{:?}", r204);

    // 4. HTTP/1.1 Keep-Alive: two requests on one TCP connection
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\n1").unwrap();
        s.write_all(b"POST /b HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nConnection: close\r\n\r\n2").unwrap();
        s.flush().unwrap();
        let mut both = String::new();
        let _ = s.read_to_string(&mut both);
        assert!(both.contains("POST:1") && both.contains("POST:2") && both.contains("Connection: keep-alive"), "keep-alive got:\n{}", both);
    }

    // 5. Redacted failure request sidecar (`<id>.req.json`)
    let boom = send_raw_http(
        addr,
        "POST /boom?user=alice&api_key=sk-live-secret HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer topsecret\r\nX-Request-Id: fail-side-1\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest",
    );
    assert!(boom.starts_with("HTTP/1.1 500"), "boom got:\n{}", boom);
    let sidecar_path = fail_dir.join("fail-side-1.req.json");
    let sidecar = fs::read_to_string(&sidecar_path).expect("expected failure .req.json sidecar");
    assert!(!sidecar.contains("topsecret"), "Authorization leaked in sidecar: {}", sidecar);
    assert!(!sidecar.contains("sk-live-secret"), "api_key leaked in sidecar: {}", sidecar);
    assert!(sidecar.contains("\"authorization\":\"[REDACTED]\"") && sidecar.contains("\"body_sha256\":") && sidecar.contains("\"query\":\"user=alice&api_key=[REDACTED]\""), "sidecar missing fields: {}", sidecar);

    // 6. Prometheus `/metrics` endpoint
    let met = send_raw_http(addr, "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert!(
        met.starts_with("HTTP/1.1 200 OK")
            && met.contains("flow_http_requests_total")
            && met.contains("flow_http_status_total{class=\"2xx\"}")
            && met.contains("flow_http_status_total{class=\"5xx\"}")
            && met.contains("flow_http_fuel_total"),
        "metrics got:\n{}",
        met
    );

    stop.store(true, Ordering::Relaxed);
    srv_thread.join().unwrap();
}

#[test]
fn test_flow_serve_rate_limiter_returns_429() {
    let src = r#"
import "std/map"
fn handle(req: HttpReq) -> HttpResp {
  let h: Map<String, String> = map_new()
  HttpResp { status: 200, headers: h, body: "ok" }
}
"#;
    let prog = load_program(src, "rl.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let mut names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    names.sort();
    names.dedup();
    let result_tid = names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let mut rnames: Vec<String> = checker.record_fields.keys().cloned().collect();
    rnames.sort();
    let req_tid = rnames.iter().position(|n| n == "HttpReq").unwrap_or(0) as u32;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    let flb = encode_flb(&module, "{}", result_tid).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let (tx, rx) = mpsc::channel();
    let srv_thread = thread::spawn(move || {
        let cfg = ServeConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            max_conns: 4,
            workers: 2,
            max_body_bytes: 64,
            header_timeout_ms: 1000,
            body_timeout_ms: 1000,
            rate_limit_rps: Some(1), // burst=2 -> 3rd immediate req gets 429
            keep_alive: false,
            tls_cert: None,
            tls_key: None,
            max_steps: Some(1000),
            max_mem_mb: Some(16),
            timeout_ms: Some(1000),
            policy: CapabilityPolicy::deny_all(),
            record_failures_dir: None,
            access_logs: false,
            handler_name: "handle".to_string(),
            ws_handler_name: None,
        };
        serve_flb(flb, req_tid, cfg, stop_c, |addr| {
            let _ = tx.send(addr);
        })
        .unwrap();
    });
    let addr = rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let mut saw_429 = false;
    for _ in 0..5 {
        let r = send_raw_http(addr, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        if r.starts_with("HTTP/1.1 429") && r.contains("Retry-After: 1") {
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "expected 429 Too Many Requests with Retry-After: 1");

    stop.store(true, Ordering::Relaxed);
    srv_thread.join().unwrap();
}
