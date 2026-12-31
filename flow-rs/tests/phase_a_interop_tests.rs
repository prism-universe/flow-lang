//! Integration tests for Phase A: hardened polyglot interop, NDJSON workers, `flow bind`, and `flow run --fn`.

use std::collections::HashMap;
use std::fs;
use std::process::Command;

use flow::bind::{emit_dts, emit_json_schema, emit_pyi};
use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::interop::{json_to_value, split_cmd_argv, value_to_json_strict, ExternAdapterSpec};
use flow::loader::load_program;
use flow::stdlib::parse_json;
use flow::types::FlowType;
use flow::vm::{FlowVM, Value};

fn python_exe() -> &'static str {
    if Command::new("python").arg("--version").output().is_ok() {
        "python"
    } else {
        "python3"
    }
}

fn run_with_externs(
    src: &str,
    policy: CapabilityPolicy,
) -> Result<(Value, String), flow::error::FlowError> {
    let prog = load_program(src, "<phase_a>")?;
    let mut checker = TypeChecker::new();
    checker.check(&prog)?;
    let mut enum_names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    enum_names.sort();
    enum_names.dedup();
    let result_tid = enum_names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let rec_fields = checker.record_fields.clone();
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
        .with_proofs(&checker.contract_proofs)
        .compile(&prog);
    let mut out = Vec::new();
    let mut vm = FlowVM::new(policy, &mut out);
    vm.result_type_id = result_tid;
    vm.record_fields = rec_fields;
    for (name, spec) in checker.extern_specs {
        vm.extern_specs.insert(
            name,
            ExternAdapterSpec {
                name: spec.name,
                binding: spec.binding,
                param_types: spec.param_types,
                ret_type: spec.ret_type,
                argv_override: None,
                persistent: false,
                timeout_ms: None,
            },
        );
    }
    let val = vm.run(&module)?;
    Ok((val, String::from_utf8(out).unwrap()))
}

#[test]
fn test_split_cmd_argv_quotes_and_errors() {
    let a = split_cmd_argv(r#""C:\Program Files\Python\python.exe" 'my worker.py' --fast"#).unwrap();
    assert_eq!(a, vec![r"C:\Program Files\Python\python.exe", "my worker.py", "--fast"]);
    assert!(split_cmd_argv(r#"python "unclosed.py"#).is_err());
    assert!(split_cmd_argv("   ").is_err());
}

#[test]
fn test_json_strict_rejects_non_finite_and_invalid_schemas() {
    assert!(value_to_json_strict(&Value::Float(f64::NAN)).is_err());
    assert!(value_to_json_strict(&Value::Float(f64::INFINITY)).is_err());
    assert!(value_to_json_strict(&Value::Float(f64::NEG_INFINITY)).is_err());

    let mut schema = HashMap::new();
    let mut user_fields = HashMap::new();
    user_fields.insert("age".to_string(), FlowType::Int);
    user_fields.insert("name".to_string(), FlowType::Str);
    schema.insert("User".to_string(), user_fields);

    // Valid record
    let ok = json_to_value(&parse_json(r#"{"name":"Ada","age":30}"#).unwrap(), &FlowType::Record("User".into()), &schema, 0);
    assert!(ok.is_ok());

    // Reject missing field
    assert!(json_to_value(&parse_json(r#"{"name":"Ada"}"#).unwrap(), &FlowType::Record("User".into()), &schema, 0).is_err());
    // Reject extra field
    assert!(json_to_value(&parse_json(r#"{"name":"Ada","age":30,"extra":true}"#).unwrap(), &FlowType::Record("User".into()), &schema, 0).is_err());
    // Reject bool for Int
    assert!(json_to_value(&parse_json("true").unwrap(), &FlowType::Int, &schema, 0).is_err());
    // Reject float for Int
    assert!(json_to_value(&parse_json("1.5").unwrap(), &FlowType::Int, &schema, 0).is_err());
}

#[test]
fn test_oneshot_record_return_large_stdin_and_env_isolation() {
    let tmp_dir = std::env::temp_dir().join("flow_phase_a_oneshot");
    let _ = fs::create_dir_all(&tmp_dir);
    let worker = tmp_dir.join("worker.py");
    fs::write(
        &worker,
        r#"import json, os, sys
args = json.load(sys.stdin)
text = args[0]
secret_seen = os.environ.get("FLOW_TEST_SECRET_TOKEN", "") != ""
print(json.dumps({"length": len(text), "secret_seen": secret_seen}))
"#,
    )
    .unwrap();
    std::env::set_var("FLOW_TEST_SECRET_TOKEN", "top-secret-do-not-leak");
    let py = python_exe();
    let wp = worker.to_string_lossy().replace('\\', "/");
    let src = format!(
        r#"
type Report {{
  length: Int
  secret_seen: Bool
}}
extern "cmd:{py} {wp}" fn inspect_payload(s: String) -> Result<Report, String>
fn pow2_str(s: String, k: Int) -> String {{
  if k <= 0 {{ s }} else {{ pow2_str(s + s, k - 1) }}
}}
let big = pow2_str("abcdefgh", 15)
match inspect_payload(big) {{
  Ok(r) => print(str(r.length) + ":" + str(r.secret_seen))
  Err(e) => print("ERR:" + e)
}}
"#,
    );
    let policy = CapabilityPolicy::with_dirs(
        false,
        false,
        false,
        false,
        true,
        vec![],
        vec![],
        vec![],
        vec![],
        vec!["*".to_string()],
    );
    let (_, out) = run_with_externs(&src, policy).unwrap();
    assert_eq!(out.trim(), "262144:false", "expected 256KB round-trip with env isolated, got {}", out);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_persistent_ndjson_worker_warm_and_crash_recovery() {
    let tmp_dir = std::env::temp_dir().join("flow_phase_a_worker");
    let _ = fs::create_dir_all(&tmp_dir);
    let worker = tmp_dir.join("daemon.py");
    fs::write(
        &worker,
        r#"import json, sys
hits = 0
for line in sys.stdin:
    req = json.loads(line)
    hits += 1
    x = req["args"][0]
    if x == -999:
        sys.exit(1)
    sys.stdout.write(json.dumps({"id": req["id"], "ok": True, "value": x + hits}) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();
    let py = python_exe();
    let wp = worker.to_string_lossy().replace('\\', "/");
    let src = format!(
        r#"
extern "cmd-worker:{py} {wp}" fn step(x: Int) -> Result<Int, String>
let a = step(10)
let b = step(10)
let c = step(-999)
let d = step(10)
print(str(a) + "|" + str(b) + "|" + str(d))
match c {{
  Ok(_) => print("BAD")
  Err(_) => print("RECOVERED")
}}
"#,
    );
    let policy = CapabilityPolicy::with_dirs(
        false,
        false,
        false,
        false,
        true,
        vec![],
        vec![],
        vec![],
        vec![],
        vec!["*".to_string()],
    );
    let (_, out) = run_with_externs(&src, policy).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    // Warm hits increment 1 -> 2, then crash on -999, then respawn resets hits -> 1!
    assert_eq!(lines, vec!["Ok(11)|Ok(12)|Ok(11)", "RECOVERED"]);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_bind_generators_pyi_dts_json_schema() {
    let src = r#"
type User {
  name: String
  age: Int
}
enum Status {
  Active
  Banned(String)
}
fn greet(u: User) -> Result<String, String> {
  Ok("hi " + u.name)
}
"#;
    let prog = load_program(src, "api.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();

    let pyi = emit_pyi(&prog, &checker);
    assert!(pyi.contains("class User(TypedDict):"));
    assert!(pyi.contains("def greet(u: User) -> ResultDict[str, str]: ..."));

    let dts = emit_dts(&prog, &checker);
    assert!(dts.contains("export interface User"));
    assert!(dts.contains("export type Status ="));
    assert!(dts.contains("export function greet(u: User):"));

    let schema = emit_json_schema(&prog, &checker);
    assert!(parse_json(&schema).is_ok(), "invalid JSON schema:\n{}", schema);
    assert!(schema.contains("\"User\""));
    assert!(schema.contains("\"greet\""));
}

#[test]
fn test_cli_run_fn_with_json_args_and_bind() {
    let tmp_dir = std::env::temp_dir().join("flow_phase_a_cli");
    let _ = fs::create_dir_all(&tmp_dir);
    let script = tmp_dir.join("policy.fl");
    fs::write(
        &script,
        r#"
fn sum_list(xs: List<Int>) -> Int {
  reduce(xs, 0, |acc, n| => acc + n)
}
fn add(a: Int, b: Int) -> Int {
  a + b
}
"#,
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_flow");

    let r1 = Command::new(bin)
        .args(["run", script.to_str().unwrap(), "--fn=sum_list", "--arg=[42]", "--json"])
        .output()
        .unwrap();
    assert!(r1.status.success(), "{}", String::from_utf8_lossy(&r1.stderr));
    assert_eq!(String::from_utf8_lossy(&r1.stdout).trim(), r#"{"ok":true,"value":42}"#);

    let r2 = Command::new(bin)
        .args(["run", script.to_str().unwrap(), "--fn=add", "--arg=[19,23]", "--json"])
        .output()
        .unwrap();
    assert!(r2.status.success(), "{}", String::from_utf8_lossy(&r2.stderr));
    assert_eq!(String::from_utf8_lossy(&r2.stdout).trim(), r#"{"ok":true,"value":42}"#);

    let r3 = Command::new(bin)
        .args(["bind", script.to_str().unwrap(), "--dts"])
        .output()
        .unwrap();
    assert!(r3.status.success(), "{}", String::from_utf8_lossy(&r3.stderr));
    assert!(String::from_utf8_lossy(&r3.stdout).contains("export function add(a: number, b: number): number;"));

    let _ = fs::remove_dir_all(&tmp_dir);
}
