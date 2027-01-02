//! Phase N3 Transport & Realtime tests (zero external dependencies):
//! - Constant-time equality (`const_time_eq`) & webhook HMAC-SHA256 verification (`verify_hmac_sha256`)
//! - Server-Sent Events response builder (`resp_sse`)
//! - Clean `--features tls` opt-in guard when default build lacks `tls`

use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::flb::encode_flb;
use flow::loader::load_program;
use flow::server::{serve_flb, ServeConfig};
use flow::vm::FlowVM;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

fn run_flow(src: &str) -> String {
    let prog = load_program(src, "n3.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    let mut out = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.run(&module).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn test_webhook_verify_hmac_and_const_time_eq() {
    let src = r#"
import "std/hash"

let sig = hmac_sha256("whsec_test", "{\"event\":\"paid\"}")
print(verify_hmac_sha256("whsec_test", "{\"event\":\"paid\"}", sig))
print(verify_hmac_sha256("whsec_test", "{\"event\":\"paid\"}", "sha256=" + sig))
print(verify_hmac_sha256("whsec_test", "{\"event\":\"tampered\"}", sig))
print(verify_hmac_sha256("wrong_secret", "{\"event\":\"paid\"}", sig))
print(const_time_eq("abc", "abc"))
print(const_time_eq("abc", "abcd"))
print(const_time_eq("abc", "abd"))
"#;
    let out = run_flow(src);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec!["true", "true", "false", "false", "true", "false", "false"]);
}

#[test]
fn test_resp_sse_formats_multiline_events() {
    let src = r#"
import "std/http"
import "std/map"

let r = resp_sse(["hello", "line1\nline2"])
print(r.status)
print(match map_get(r.headers, "Content-Type") {
  Ok(v) => v
  Err(_) => ""
})
print(match map_get(r.headers, "Cache-Control") {
  Ok(v) => v
  Err(_) => ""
})
print(r.body)
"#;
    let out = run_flow(src);
    assert!(out.starts_with("200\ntext/event-stream; charset=utf-8\nno-cache\n"), "got:\n{}", out);
    assert!(out.contains("data: hello\n\ndata: line1\ndata: line2\n\n"), "got:\n{}", out);
}

#[cfg(not(feature = "tls"))]
#[test]
fn test_tls_flags_report_actionable_feature_hint_in_slim_build() {
    let src = r#"
import "std/map"
fn handle(req: HttpReq) -> HttpResp {
  let h: Map<String, String> = map_new()
  HttpResp { status: 200, headers: h, body: "ok" }
}
"#;
    let prog = load_program(src, "tls.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    let flb = encode_flb(&module, "{}", 0).unwrap();
    let cfg = ServeConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        max_conns: 4,
        workers: 1,
        max_body_bytes: 64,
        header_timeout_ms: 1000,
        body_timeout_ms: 1000,
        rate_limit_rps: None,
        keep_alive: false,
        tls_cert: Some("cert.pem".to_string()),
        tls_key: Some("key.pem".to_string()),
        max_steps: None,
        max_mem_mb: None,
        timeout_ms: None,
        policy: CapabilityPolicy::deny_all(),
        record_failures_dir: None,
        access_logs: false,
        handler_name: "handle".to_string(),
        ws_handler_name: None,
    };
    let err = serve_flb(flb, 0, cfg, Arc::new(AtomicBool::new(false)), |_| {}).unwrap_err();
    assert!(err.contains("--features tls"), "got: {}", err);
}
