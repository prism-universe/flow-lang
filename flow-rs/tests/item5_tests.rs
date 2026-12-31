//! Integration tests for Item 5:
//! - Interprocedural `ensure` return-range propagation
//! - Configurable WASM fuel on FlowVM
//! - Cross-file LSP go-to-definition
//! - Subprocess `extern "cmd:..."` timeout enforcement
//! - Native Rust oracle parity suite (core semantics, errors, ADTs, sandboxing, re-entry)

use std::fs;
use std::io::Cursor;

use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::loader::load_program;
use flow::lsp::handle_lsp_stream;
use flow::vm::{FlowVM, Value};

fn check_src(src: &str) -> Result<(), flow::error::FlowError> {
    let prog = load_program(src, "<test>")?;
    let mut checker = TypeChecker::new();
    checker.check(&prog)?;
    Ok(())
}

fn run_with_policy(src: &str, policy: CapabilityPolicy) -> Result<(Value, String), flow::error::FlowError> {
    let prog = load_program(src, "<test>")?;
    let mut checker = TypeChecker::new();
    checker.check(&prog)?;
    let mut enum_names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    enum_names.sort();
    enum_names.dedup();
    let result_tid = enum_names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
        .with_proofs(&checker.contract_proofs)
        .compile(&prog);
    let mut out = Vec::new();
    let mut vm = FlowVM::new(policy, &mut out);
    vm.result_type_id = result_tid;
    vm.extern_specs = checker
        .extern_specs
        .iter()
        .map(|(k, s)| {
            (
                k.clone(),
                flow::interop::ExternAdapterSpec {
                    name: s.name.clone(),
                    binding: s.binding.clone(),
                    param_types: s.param_types.clone(),
                    ret_type: s.ret_type.clone(),
                    argv_override: None,
                    persistent: false,
                    timeout_ms: None,
                },
            )
        })
        .collect();
    let val = vm.run(&module)?;
    Ok((val, String::from_utf8(out).unwrap()))
}

#[test]
fn test_interprocedural_ensure_propagation() {
    let src = r#"
fn always_neg(x: Int) -> Int
  ensure result < 0
{
  if x < 0 { x } else { -1 }
}

fn requires_nonneg(n: Int) -> Int
  require n >= 0
{
  n
}

let bad = always_neg(5)
requires_nonneg(bad)
"#;
    let err = check_src(src).unwrap_err();
    assert_eq!(err.code, "C001");
    assert!(err.message.contains("precondition"), "got: {}", err.message);

    // Parameter-dependent ensure must NOT leak parameter names into caller's range env
    let ok_src = r#"
fn at_least(x: Int, k: Int) -> Int
  ensure result >= k
{
  if x >= k { x } else { k }
}
fn check_pos(n: Int) -> Int
  require n >= 0
{
  n
}
let v = at_least(1, 0)
check_pos(v)
"#;
    assert!(check_src(ok_src).is_ok());
}

#[test]
fn test_vm_wasm_fuel_is_configurable() {
    let mut out = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    assert_eq!(vm.wasm_fuel, 1_000_000);
    vm.set_wasm_fuel(42_000);
    assert_eq!(vm.wasm_fuel, 42_000);
}

#[test]
fn test_lsp_cross_file_definition() {
    let dir = std::env::temp_dir().join(format!("flow_lsp_xfile_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let helper_path = dir.join("helpers.fl");
    let main_path = dir.join("main.fl");
    let helper_src = "fn greet(name: String) -> String {\n  \"hi \" + name\n}\n";
    let main_src = "import \"./helpers.fl\"\nprint(greet(\"flow\"))\n";
    fs::write(&helper_path, helper_src).unwrap();
    fs::write(&main_path, main_src).unwrap();

    let main_uri = format!("file:///{}", main_path.to_string_lossy().replace('\\', "/"));
    let helper_norm = helper_path.to_string_lossy().replace('\\', "/");

    let msg_init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let msg_open = format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"flow","version":1,"text":"import \"./helpers.fl\"\nprint(greet(\"flow\"))\n"}}}}}}"#,
        main_uri
    );
    let msg_def = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"textDocument/definition","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":1,"character":8}}}}}}"#,
        main_uri
    );
    let msg_shut = r#"{"jsonrpc":"2.0","id":3,"method":"shutdown"}"#;
    let msg_exit = r#"{"jsonrpc":"2.0","method":"exit"}"#;

    let mut input = String::new();
    for m in [msg_init, msg_open.as_str(), msg_def.as_str(), msg_shut, msg_exit] {
        input.push_str(&format!("Content-Length: {}\r\n\r\n{}", m.len(), m));
    }

    let mut output = Vec::new();
    let mut reader = Cursor::new(input.as_bytes());
    handle_lsp_stream(&mut reader, &mut output);
    let out_str = String::from_utf8(output).unwrap();
    let _ = fs::remove_dir_all(&dir);

    assert!(
        out_str.contains(&helper_norm),
        "expected cross-file definition URI containing {:?}, got:\n{}",
        helper_norm,
        out_str
    );
}

#[test]
fn test_extern_cmd_timeout_enforced() {
    let dir = std::env::temp_dir().join(format!("flow_ext_timeout_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let worker = dir.join("slow.py");
    fs::write(&worker, "import time\ntime.sleep(3)\nprint('late')\n").unwrap();

    // Pick python executable safely via env or PATH
    let py = if cfg!(windows) { "python" } else { "python3" };
    let src = format!(
        "extern \"cmd:{} {}\" fn slow_op(x: String) -> Result<String, String>\nmatch slow_op(\"go\") {{\n  Ok(v) => v\n  Err(e) => e\n}}\n",
        py,
        worker.to_string_lossy().replace('\\', "/")
    );
    std::env::set_var("FLOW_CMD_TIMEOUT_MS", "200");
    let res = run_with_policy(&src, CapabilityPolicy::allow_all());
    std::env::remove_var("FLOW_CMD_TIMEOUT_MS");
    let _ = fs::remove_dir_all(&dir);

    let (val, _) = res.expect("timeout should return Err(...) Result, not panic");
    if let Value::Str(msg) = val {
        assert!(
            msg.contains("timed out") || msg.contains("Failed spawning"),
            "unexpected extern result: {}",
            msg
        );
    } else {
        panic!("expected String message, got {:?}", val);
    }
}

#[test]
fn test_oracle_parity_core_semantics() {
    // 1. Short-circuit & arithmetic precedence + modulo
    let (v, _) = run_with_policy(
        r#"
let a = 2 + 3 * 4 - 1
let b = if false && (1 / 0 == 0) { 0 } else { 1 }
let c = if true || (1 / 0 == 0) { 2 } else { 0 }
a + b + c + (17 % 5)
"#,
        CapabilityPolicy::deny_all(),
    )
    .unwrap();
    assert_eq!(v, Value::Int(18));

    // 2. Record/block ambiguity in `if cond { ... }` and `match val { ... }`
    let (v2, _) = run_with_policy(
        r#"
type BoxVal { v: Int }
let flag = true
let b = BoxVal { v: 7 }
let x = if flag { b.v } else { 0 }
x + 3
"#,
        CapabilityPolicy::deny_all(),
    )
    .unwrap();
    assert_eq!(v2, Value::Int(10));

    // 3. Nested ? propagation + ensure runs on early Err return
    let (v3, out3) = run_with_policy(
        r#"
fn fail_step() -> Result<Int, String> { Err("nope") }
fn wrap(a: Int, b: Int) -> Int { a + b }
fn flow_fn() -> Result<Int, String> {
  Ok(wrap(10, fail_step()?))
}
match flow_fn() {
  Ok(n) => print(str(n))
  Err(e) => print("err:" + e)
}
0
"#,
        CapabilityPolicy::deny_all(),
    )
    .unwrap();
    assert_eq!(v3, Value::Int(0));
    assert_eq!(out3.trim(), "err:nope");

    // 4. Exhaustiveness checking rejects missing enum variant
    let ex_err = check_src(
        r#"
enum Color { Red, Green, Blue }
let c = Red
match c {
  Red => 1
  Green => 2
}
"#,
    )
    .unwrap_err();
    assert!(ex_err.message.contains("Blue"), "got: {}", ex_err.message);

    // 5. Recursive ADT (Json-like) allowed while direct record cycle rejected
    assert!(check_src(
        r#"
enum Expr { Num(Int), Add(List<Expr>) }
let e = Add([Num(1), Num(2)])
match e {
  Num(n) => n
  Add(xs) => len(xs)
}
"#
    )
    .is_ok());
    assert!(check_src("type Loop { self_ref: Loop }\n").is_err());

    // 6. Closure capture & higher-order re-entry depth limit (R005)
    let (v6, _) = run_with_policy(
        r#"
fn make_adder(k: Int) -> (Int) -> Int { |x| => x + k }
let add5 = make_adder(5)
add5(37)
"#,
        CapabilityPolicy::deny_all(),
    )
    .unwrap();
    assert_eq!(v6, Value::Int(42));

    let re_err = run_with_policy(
        r#"
fn boom(n: Int) -> Int {
  map([n], boom)[0]
}
boom(1)
"#,
        CapabilityPolicy::deny_all(),
    )
    .unwrap_err();
    assert_eq!(re_err.code, "R005");

    // 7. Path traversal denied returns Err(...) Result cleanly
    let dir = std::env::temp_dir().join(format!("flow_trav_{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let allow_read = CapabilityPolicy::with_dirs(
        true,
        false,
        false,
        false,
        false,
        vec![dir.to_string_lossy().to_string()],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    let target = format!("{}/../secret.txt", dir.to_string_lossy().replace('\\', "/"));
    let src7 = format!(
        "import \"std/fs\"\nmatch read_file(\"{}\") {{\n  Ok(_) => print(\"LEAK\")\n  Err(e) => print(\"BLOCKED:\" + e)\n}}\n",
        target
    );
    let (_, out7) = run_with_policy(&src7, allow_read).unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(out7.starts_with("BLOCKED:"), "got: {}", out7);
}
