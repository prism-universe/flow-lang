//! Phase N2 Flagship Networking DX & Replay tests (zero external dependencies):
//! - `url_query_params_all`, `form_encode`, `parse_cookies`, `route_match`
//! - Pure `resp_json`, `resp_text`, `resp_with_cors` helpers (under `deny_all()`)
//! - `flow replay-http` CLI end-to-end against a `.req.json` sidecar (`--body=`, SHA-256 verification, `--json`)

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::loader::load_program;
use flow::vm::FlowVM;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_flow")
}

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("flow_n2_{}", name));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn run_flow(src: &str) -> String {
    let prog = load_program(src, "n2.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let mut names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    names.sort();
    names.dedup();
    let result_tid = names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    let mut out = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.result_type_id = result_tid;
    vm.run(&module).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn test_url_helpers_and_route_match() {
    let src = r#"
import "std/url"
import "std/map"

let qp = match url_query_params_all("/items?tag=a&tag=b&q=hello+world") {
  Ok(m) => m
  Err(_) => map_new()
}
let tags = match map_get(qp, "tag") {
  Ok(xs) => xs
  Err(_) => []
}
print(len(tags))
let qvals = match map_get(qp, "q") {
  Ok(xs) => xs
  Err(_) => []
}
print(qvals[0])

let form: Map<String, String> = map_new()
  |> map_set("a", "1 2")
  |> map_set("b", "x&y")
print(form_encode(form))

let ck = parse_cookies("sid=abc123; theme=dark; empty")
print(match map_get(ck, "theme") {
  Ok(v) => v
  Err(_) => "none"
})

let m1 = match route_match("/users/:id/files/*rest", "/users/42/files/a/b%20c.txt") {
  Ok(p) => (match map_get(p, "id") {
    Ok(v) => v
    Err(_) => ""
  }) + "|" + (match map_get(p, "rest") {
    Ok(v) => v
    Err(_) => ""
  })
  Err(_) => "miss"
}
print(m1)

let m2 = match route_match("/users/:id", "/posts/42") {
  Ok(_) => "hit"
  Err(e) => e
}
print(m2)
"#;
    let out = run_flow(src);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "2");
    assert_eq!(lines[1], "hello world");
    assert_eq!(lines[2], "a=1%202&b=x%26y");
    assert_eq!(lines[3], "dark");
    assert_eq!(lines[4], "42|a/b c.txt");
    assert_eq!(lines[5], "no match");
}

#[test]
fn test_pure_http_response_builders_and_cors() {
    let src = r#"
import "std/http"
import "std/map"

let r = resp_json(201, "{\"ok\":true}") |> resp_with_cors("https://app.example.com")
print(r.status)
print(r.body)
print(match map_get(r.headers, "Content-Type") {
  Ok(v) => v
  Err(_) => ""
})
print(match map_get(r.headers, "Access-Control-Allow-Origin") {
  Ok(v) => v
  Err(_) => ""
})
print(match map_get(r.headers, "Vary") {
  Ok(v) => v
  Err(_) => ""
})

let t = resp_text(404, "not found")
print(t.status)
print(match map_get(t.headers, "Content-Type") {
  Ok(v) => v
  Err(_) => ""
})
"#;
    let out = run_flow(src);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "201");
    assert_eq!(lines[1], "{\"ok\":true}");
    assert_eq!(lines[2], "application/json; charset=utf-8");
    assert_eq!(lines[3], "https://app.example.com");
    assert_eq!(lines[4], "Origin");
    assert_eq!(lines[5], "404");
    assert_eq!(lines[6], "text/plain; charset=utf-8");
}

#[test]
fn test_replay_http_cli_end_to_end() {
    let dir = temp_dir("replay_http");
    let body = "hello-replay";
    let body_sha = flow::stdlib::sha256_hex(body.as_bytes());
    let req_json = format!(
        "{{\"schema_version\":1,\"request_id\":\"rep-42\",\"method\":\"POST\",\"path\":\"/users/99\",\"query\":\"v=1\",\"headers\":{{\"x-mode\":\"ok\"}},\"body_bytes\":{},\"body_sha256\":\"{}\",\"status\":500,\"fuel\":10,\"error\":\"prev\"}}",
        body.len(),
        body_sha
    );
    let req_path = dir.join("rep-42.req.json");
    let handler_path = dir.join("handler.fl");
    fs::write(&req_path, &req_json).unwrap();
    fs::write(
        &handler_path,
        r#"
import "std/http"
import "std/url"
import "std/map"

fn handle(req: HttpReq) -> HttpResp {
  let id = match route_match("/users/:id", req.path) {
    Ok(p) => match map_get(p, "id") {
      Ok(v) => v
      Err(_) => "?"
    }
    Err(_) => "?"
  }
  resp_json(200, id + ":" + req.body)
}
"#,
    )
    .unwrap();

    let ok = Command::new(bin())
        .args([
            "replay-http",
            req_path.to_str().unwrap(),
            handler_path.to_str().unwrap(),
            &format!("--body={}", body),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&ok.stderr));
    let out = String::from_utf8_lossy(&ok.stdout);
    assert!(
        out.contains("\"status\":200")
            && out.contains("\"body_hash_match\":true")
            && out.contains("\"body\":\"99:hello-replay\""),
        "got: {}",
        out
    );

    let mismatch = Command::new(bin())
        .args([
            "replay-http",
            req_path.to_str().unwrap(),
            handler_path.to_str().unwrap(),
            "--body=tampered",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(mismatch.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&mismatch.stdout).contains("\"body_hash_match\":false"));
}
