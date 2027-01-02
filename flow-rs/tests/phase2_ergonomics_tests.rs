//! Phase 2 "Cut Coding Friction" tests:
//! - Generic `type Box<T>` and `type Pair<A, B>` records (type-erased runtime, distinct static types)
//! - Generic `fn id<T>(x: T) -> T`, `swap<A, B>`, `first<T>`, pipe & nested generic calls
//! - `flow fmt` round-trip preserving `<T, U>` type parameters
//! - Structured `std/http` (`http_get_headers`, `http_post_json`, `http_fetch`) via `VirtualEnv` + `net.http` capability
//! - Reverse `flow bind --from-py=` and `flow bind --from-dts=`
//! - `flow init --template=webhook`, `--template=edge-proxy`, and persistent NDJSON `--template=worker`

use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::Command;

use flow::capabilities::{collect_capability_details, CapabilityPolicy};
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::fmt::format_source_preserving_comments;
use flow::loader::load_program;
use flow::vm::{FlowVM, VirtualEnv};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_flow")
}

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("flow_p2_erg_{}", name));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn run_flow_with_venv(src: &str, name: &str, venv: Option<VirtualEnv>) -> String {
    let prog = load_program(src, name).expect("parse ok");
    let mut checker = TypeChecker::new();
    checker.check(&prog).expect("typecheck ok");
    let mut names: Vec<String> = checker
        .variant_infos
        .values()
        .map(|v| v.enum_name.clone())
        .collect();
    names.sort();
    names.dedup();
    let tid = names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    let mut out = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.result_type_id = tid;
    vm.virtual_env = venv;
    vm.run(&module).expect("run ok");
    String::from_utf8(out).unwrap()
}

#[test]
fn test_generic_records_and_functions_runtime_and_fmt() {
    let src = r#"
type Box<T> {
  value: T
}

type Pair<A, B> {
  first: A
  second: B
}

fn id<T>(x: T) -> T {
  let y: T = x
  y
}

fn wrap<T>(x: T) -> Box<T> {
  Box { value: x }
}

fn unbox<T>(b: Box<T>) -> T {
  b.value
}

fn swap<A, B>(p: Pair<A, B>) -> Pair<B, A> {
  Pair { first: p.second, second: p.first }
}

let bi: Box<Int> = Box { value: 42 }
let bs = Box { value: "flow" }
let nested = Box { value: Box { value: 7 } }
let p = Pair { first: 10, second: "hi" }
let sp = swap(p)
print(str(unbox(bi)))
print(bs.value)
print(str(nested.value.value))
print(sp.first + ":" + str(sp.second))
print(str(99 |> id))
print(unbox(wrap("ok")))
"#;
    let out = run_flow_with_venv(src, "generics.fl", None);
    assert_eq!(out.lines().collect::<Vec<_>>(), vec!["42", "flow", "7", "hi:10", "99", "ok"]);

    // Formatter round-trip preserves generic parameter lists on type and fn declarations.
    let prog = load_program(src, "generics.fl").unwrap();
    let formatted = format_source_preserving_comments(src, &prog).unwrap();
    assert!(formatted.contains("type Box<T>"), "got:\n{}", formatted);
    assert!(formatted.contains("type Pair<A, B>"), "got:\n{}", formatted);
    assert!(formatted.contains("fn id<T>(x: T) -> T"), "got:\n{}", formatted);
    assert!(formatted.contains("fn swap<A, B>(p: Pair<A, B>) -> Pair<B, A>"), "got:\n{}", formatted);
    let reparsed = load_program(&formatted, "generics_fmt.fl").unwrap();
    let mut c2 = TypeChecker::new();
    c2.check(&reparsed).unwrap();
}

#[test]
fn test_generic_record_type_safety_rejects_mismatches() {
    // Box<Int> must NOT be assignable to Box<String>.
    let bad_assign = r#"
type Box<T> { value: T }
let bi: Box<Int> = Box { value: 1 }
let bs: Box<String> = bi
"#;
    let p = load_program(bad_assign, "bad_assign.fl").unwrap();
    let mut c = TypeChecker::new();
    let err = c.check(&p).expect_err("expected T002 mismatch");
    assert_eq!(err.code, "T002", "got: {:?}", err);

    // Wrong arity on generic record.
    let bad_arity = r#"
type Box<T> { value: T }
let b: Box<Int, String> = Box { value: 1 }
"#;
    let p2 = load_program(bad_arity, "bad_arity.fl").unwrap();
    let mut c2 = TypeChecker::new();
    let err2 = c2.check(&p2).expect_err("expected T003 arity error");
    assert_eq!(err2.code, "T003", "got: {:?}", err2);

    // Calling generic function with conflicting types for same T.
    let bad_same = r#"
fn same<T>(a: T, b: T) -> T { a }
let x = same(1, "no")
"#;
    let p3 = load_program(bad_same, "bad_same.fl").unwrap();
    let mut c3 = TypeChecker::new();
    let err3 = c3.check(&p3).expect_err("expected T002 conflict");
    assert_eq!(err3.code, "T002", "got: {:?}", err3);

    // Calling generic function with direct record cycle rejected.
    let bad_cycle = r#"
type Node<T> { val: T }
type Loop { next: Node<Loop> }
"#;
    let p4 = load_program(bad_cycle, "bad_cycle.fl").unwrap();
    let mut c4 = TypeChecker::new();
    let err4 = c4.check(&p4).expect_err("expected T017 cycle");
    assert_eq!(err4.code, "T017", "got: {:?}", err4);

    // Generic function cannot be referenced uncalled as a value.
    let bad_val = r#"
fn id<T>(x: T) -> T { x }
let f = id
"#;
    let p5 = load_program(bad_val, "bad_val.fl").unwrap();
    let mut c5 = TypeChecker::new();
    let err5 = c5.check(&p5).expect_err("expected T006");
    assert_eq!(err5.code, "T006", "got: {:?}", err5);

    // Duplicate type params rejected.
    let bad_dup = r#"
type Dup<T, T> { a: T }
"#;
    let p6 = load_program(bad_dup, "bad_dup.fl").unwrap();
    let mut c6 = TypeChecker::new();
    let err6 = c6.check(&p6).expect_err("expected T004");
    assert_eq!(err6.code, "T004", "got: {:?}", err6);
}

#[test]
fn test_structured_http_helpers_venv_and_capabilities() {
    let src = r#"
import "std/http"
import "std/map"
import "std/test"

let hdrs: Map<String, String> = map_new() |> map_set("Authorization", "Bearer tok")
match http_get_headers("https://api.example.com/items", hdrs) {
  Ok(body) => assert_eq(body, "{\"items\":[]}", "get headers body")
  Err(e) => assert(false, e)
}
match http_post_json("https://api.example.com/items", "{\"name\":\"a\"}", hdrs) {
  Ok(body) => assert_eq(body, "{\"items\":[]}", "post json body")
  Err(e) => assert(false, e)
}
match http_fetch("GET", "https://api.example.com/items", hdrs, "") {
  Ok(resp) => {
    match map_get(resp, "status") {
      Ok(s) => assert_eq(s, "200", "status")
      Err(e) => assert(false, e)
    }
    match map_get(resp, "content_type") {
      Ok(ct) => assert_eq(ct, "application/json", "content_type")
      Err(e) => assert(false, e)
    }
    match map_get(resp, "ok") {
      Ok(okv) => assert_eq(okv, "true", "ok")
      Err(e) => assert(false, e)
    }
  }
  Err(e) => assert(false, e)
}
match http_fetch("GET", "https://api.example.com/unmocked", hdrs, "") {
  Ok(_) => assert(false, "expected unmocked error")
  Err(_) => print("unmocked-err-ok")
}
"#;
    let prog = load_program(src, "http_struct.fl").unwrap();
    let (caps, _) = collect_capability_details(&prog);
    assert!(caps.contains(&"net.http".to_string()), "expected net.http in {:?}", caps);

    let mut venv = VirtualEnv::default();
    venv.http.insert("https://api.example.com/items".to_string(), "{\"items\":[]}".to_string());
    let out = run_flow_with_venv(src, "http_struct.fl", Some(venv));
    assert_eq!(out.trim(), "unmocked-err-ok");

    // Without VirtualEnv and deny_all policy, all three fail cleanly with Permission denied.
    let deny_src = r#"
import "std/http"
import "std/map"
let h: Map<String, String> = map_new()
match http_fetch("GET", "https://example.com", h, "") {
  Ok(_) => print("BAD")
  Err(e) => print(e)
}
"#;
    let p_deny = load_program(deny_src, "http_deny.fl").unwrap();
    let mut c_deny = TypeChecker::new();
    c_deny.check(&p_deny).unwrap();
    let mut names: Vec<String> = c_deny.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    names.sort();
    names.dedup();
    let tid = names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let module = BytecodeCompiler::new(c_deny.variant_infos, c_deny.record_fields).compile(&p_deny);
    let mut sink = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut sink);
    vm.result_type_id = tid;
    vm.run(&module).unwrap();
    let deny_out = String::from_utf8(sink).unwrap();
    assert!(deny_out.contains("Permission denied: net.http"), "got: {}", deny_out);
}

#[test]
fn test_reverse_bind_from_py_and_dts() {
    let dir = temp_dir("reverse_bind");
    let py_file = dir.join("worker.py");
    fs::write(
        &py_file,
        r#"from typing import TypedDict, Optional

class Invoice(TypedDict):
    id: int
    total: float
    paid: bool

def score_order(order_id: int, tags: list[str], meta: dict[str, str]) -> float:
    return 1.0

def _private_helper(x: int) -> int:
    return x

def lookup(key: str, default: Optional[str] = None) -> Optional[str]:
    return default
"#,
    )
    .unwrap();

    let py_out = Command::new(bin())
        .args(["bind", &format!("--from-py={}", py_file.display())])
        .output()
        .unwrap();
    assert_eq!(py_out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&py_out.stderr));
    let py_text = String::from_utf8_lossy(&py_out.stdout);
    assert!(py_text.contains("type Invoice {"), "got:\n{}", py_text);
    assert!(py_text.contains("id: Int"), "got:\n{}", py_text);
    assert!(py_text.contains("fn score_order(order_id: Int, tags: List<String>, meta: Map<String, String>) -> Result<Float, String>"), "got:\n{}", py_text);
    assert!(!py_text.contains("_private_helper"), "private fn leaked:\n{}", py_text);
    assert!(py_text.contains("fn lookup(key: String, default: Result<String, String>) -> Result<String, String>"), "got:\n{}", py_text);

    // Generated .fl from Python MUST parse and type-check cleanly!
    let py_prog = load_program(&py_text, "py_bindings.fl").unwrap();
    let mut c_py = TypeChecker::new();
    c_py.check(&py_prog).expect("generated py bindings must type-check");

    let dts_file = dir.join("api.d.ts");
    fs::write(
        &dts_file,
        r#"export interface User {
  readonly id: number;
  name: string;
  active?: boolean;
}

export function fetchUser(id: number, scopes: string[]): Promise<User>;
export declare function ping(host: string): boolean;
"#,
    )
    .unwrap();

    let dts_out = Command::new(bin())
        .args(["bind", &format!("--from-dts={}", dts_file.display())])
        .output()
        .unwrap();
    assert_eq!(dts_out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&dts_out.stderr));
    let dts_text = String::from_utf8_lossy(&dts_out.stdout);
    assert!(dts_text.contains("type User {"), "got:\n{}", dts_text);
    assert!(dts_text.contains("fn fetchUser(id: Float, scopes: List<String>) -> Result<User, String>"), "got:\n{}", dts_text);
    assert!(dts_text.contains("fn ping(host: String) -> Result<Bool, String>"), "got:\n{}", dts_text);

    // Generated .fl from .d.ts MUST parse and type-check cleanly!
    let dts_prog = load_program(&dts_text, "dts_bindings.fl").unwrap();
    let mut c_dts = TypeChecker::new();
    c_dts.check(&dts_prog).expect("generated dts bindings must type-check");
}

#[test]
fn test_init_templates_webhook_edge_proxy_and_worker() {
    for tpl in ["webhook", "edge-proxy", "worker"] {
        let dir = temp_dir(&format!("tpl_{}", tpl));
        let st = Command::new(bin())
            .args(["init", dir.to_str().unwrap(), &format!("--template={}", tpl)])
            .status()
            .unwrap();
        assert_eq!(st.code(), Some(0), "init --template={} failed", tpl);

        let main_fl = dir.join("main.fl");
        let chk = Command::new(bin())
            .args(["check", main_fl.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            chk.status.code(),
            Some(0),
            "template '{}' main.fl failed check: {}",
            tpl,
            String::from_utf8_lossy(&chk.stderr)
        );
    }

    let worker_dir = temp_dir("tpl_worker");
    let _ = Command::new(bin())
        .args(["init", worker_dir.to_str().unwrap(), "--template=worker"])
        .status()
        .unwrap();
    let toml = fs::read_to_string(worker_dir.join("flow.toml")).unwrap();
    assert!(toml.contains("cmd-worker:python*"), "got:\n{}", toml);
    let main_src = fs::read_to_string(worker_dir.join("main.fl")).unwrap();
    assert!(main_src.contains("cmd-worker:python worker.py"), "got:\n{}", main_src);
    let py_src = fs::read_to_string(worker_dir.join("worker.py")).unwrap();
    assert!(py_src.contains("req.get(\"id\")") && py_src.contains("\"value\""), "got:\n{}", py_src);
    let _ = io::sink();
}
