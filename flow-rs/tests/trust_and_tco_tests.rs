//! Tests for Tail-Call Optimization, sandboxed std/fs additions, and CLI Trust Receipts / --strict-policy.

use std::fs;
use std::process::Command;

use flow::bytecode::{Constant, OpCode};
use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::loader::load_program;
use flow::vm::{FlowVM, Value};

fn compile_checked(src: &str) -> flow::compiler::CompiledModule {
    let prog = load_program(src, "<test>").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
        .with_proofs(&checker.contract_proofs)
        .compile(&prog)
}

#[test]
fn test_tail_call_optimization_runs_past_stack_limit() {
    // 50,000 iterations is 50x deeper than max_call_depth = 1000.
    let src = r#"
fn sum_to(n: Int, acc: Int) -> Int {
  if n == 0 {
    acc
  } else {
    sum_to(n - 1, acc + n)
  }
}
sum_to(50000, 0)
"#;
    let module = compile_checked(src);
    let mut has_tail_call = false;
    for c in &module.main_code.constants {
        if let Constant::Code(code) = c {
            if code.name == "sum_to" {
                has_tail_call = code.ops.iter().any(|op| matches!(op, OpCode::TailCall(2)));
            }
        }
    }
    assert!(has_tail_call, "sum_to should emit OpCode::TailCall(2)");

    let mut out = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.set_max_steps(2_000_000);
    let val = vm.run(&module).unwrap();
    assert_eq!(val, Value::Int(50_000 * 50_001 / 2));

    // Infinite tail recursion must still halt cleanly on fuel (R007).
    let inf_src = "fn spin(n: Int) -> Int { spin(n + 1) }\nspin(0)\n";
    let inf_mod = compile_checked(inf_src);
    let mut out2 = Vec::new();
    let mut vm2 = FlowVM::new(CapabilityPolicy::deny_all(), &mut out2);
    vm2.set_max_steps(10_000);
    let err = vm2.run(&inf_mod).unwrap_err();
    assert_eq!(err.code, "R007");
}

#[test]
fn test_tco_disabled_when_runtime_ensure_exists() {
    let src = r#"
fn countdown(n: Int) -> Int
  ensure result == 0
{
  if n == 0 { 0 } else { countdown(n - 1) }
}
countdown(3)
"#;
    let module = compile_checked(src);
    for c in &module.main_code.constants {
        if let Constant::Code(code) = c {
            if code.name == "countdown" {
                assert!(
                    !code.ops.iter().any(|op| matches!(op, OpCode::TailCall(_))),
                    "countdown with runtime ensure must not skip postcondition via TailCall"
                );
            }
        }
    }
}

#[test]
fn test_std_fs_dir_and_file_ops_sandboxed() {
    let dir = std::env::temp_dir().join(format!("flow_fs_ops_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let dir_s = dir.to_string_lossy().replace('\\', "/");

    let src = format!(
        r#"
import "std/fs"
let _ = mkdir_all("{d}/sub")?
let _ = write_file("{d}/sub/a.txt", "hello")?
let _ = write_file("{d}/b.txt", "world")?
let ex = exists("{d}/sub/a.txt")?
let entries = list_dir("{d}")?
let _ = remove_file("{d}/b.txt")?
let ex2 = exists("{d}/b.txt")?
assert(ex == true, "a.txt exists")
assert(ex2 == false, "b.txt removed")
assert(entries == ["b.txt", "sub"], "sorted entries")
print("fs-ops-ok")
"#,
        d = dir_s
    );
    let wrapped = format!(
        "fn run_ops() -> Result<Unit, String> {{\n{}\nOk(())\n}}\nmatch run_ops() {{\n  Ok(_) => print(\"done\")\n  Err(e) => print(\"ERR:\" + e)\n}}\n",
        src.replace("import \"std/fs\"\n", "")
    );
    let full = format!("import \"std/fs\"\n{}", wrapped);
    let prog = load_program(&full, "<test>").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let mut enum_names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    enum_names.sort();
    enum_names.dedup();
    let result_tid = enum_names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
        .with_proofs(&checker.contract_proofs)
        .compile(&prog);

    // Denied by default
    let mut out_denied = Vec::new();
    let mut vm_denied = FlowVM::new(CapabilityPolicy::deny_all(), &mut out_denied);
    vm_denied.result_type_id = result_tid;
    vm_denied.run(&module).unwrap();
    assert!(String::from_utf8(out_denied).unwrap().contains("ERR:Permission denied"));

    // Allowed strictly inside temp dir
    let policy = CapabilityPolicy::with_dirs(
        true,
        true,
        false,
        false,
        false,
        vec![dir.to_string_lossy().to_string()],
        vec![dir.to_string_lossy().to_string()],
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    let mut out_ok = Vec::new();
    let mut vm_ok = FlowVM::new(policy, &mut out_ok);
    vm_ok.result_type_id = result_tid;
    vm_ok.run(&module).unwrap();
    let out_str = String::from_utf8(out_ok).unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(out_str.contains("fs-ops-ok") && out_str.contains("done"), "got: {}", out_str);
}

#[test]
fn test_cli_trust_receipt_and_strict_policy() {
    let dir = std::env::temp_dir().join(format!("flow_receipt_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let script = dir.join("needs_fs.fl");
    fs::write(
        &script,
        "import \"std/fs\"\nmatch read_file(\"secret.txt\") {\n  Ok(s) => print(s)\n  Err(e) => print(e)\n}\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_flow");
    let v_out = Command::new(bin)
        .args(["verify", "--json", script.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(v_out.status.success());
    let json = String::from_utf8(v_out.stdout).unwrap();
    assert!(json.contains("\"receipt_version\":1"), "got: {}", json);
    assert!(json.contains("\"source_sha256\":"), "got: {}", json);
    assert!(json.contains("\"fuel_bounded\":false"), "got: {}", json);
    assert!(json.contains("\"external_escape\":false"), "got: {}", json);
    assert!(json.contains("\"policy_ok\":false"), "got: {}", json);

    // Human Trust Receipt renders cleanly
    let h_out = Command::new(bin)
        .args(["verify", script.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(h_out.status.success());
    let human = String::from_utf8(h_out.stdout).unwrap();
    assert!(human.contains("Flow Trust Receipt") && human.contains("UNDECLARED"), "got: {}", human);

    // --strict-policy refuses to execute undeclared capabilities
    let r_out = Command::new(bin)
        .args(["run", "--strict-policy", script.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(!r_out.status.success(), "expected --strict-policy to fail closed");
    let err = String::from_utf8(r_out.stderr).unwrap();
    assert!(err.contains("undeclared capabilities"), "got: {}", err);
}

#[test]
fn test_cli_self_update_dry_run() {
    let bin = env!("CARGO_BIN_EXE_flow");
    let out = Command::new(bin)
        .args(["--update", "--dry-run"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("Would run (slim):"), "got: {}", stdout);
    assert!(stdout.contains("install."), "got: {}", stdout);

    let out_full = Command::new(bin)
        .args(["update", "--full", "--dry-run"])
        .output()
        .unwrap();
    assert!(out_full.status.success());
    let stdout_full = String::from_utf8(out_full.stdout).unwrap();
    assert!(stdout_full.contains("Would run (full):"), "got: {}", stdout_full);
}
