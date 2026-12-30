//! Regression tests from the v1.0.0 adversarial security & soundness audit.

use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::loader::load_program;
use flow::vm::FlowVM;

fn check(src: &str) -> Result<Vec<(String, String, &'static str)>, flow::error::FlowError> {
    let prog = load_program(src, "<audit>")?;
    let mut checker = TypeChecker::new();
    checker.check(&prog)?;
    Ok(checker.contract_proofs.into_iter().map(|p| (p.fn_name, p.kind, p.status)).collect())
}

fn run_with(src: &str, policy: CapabilityPolicy, max_steps: Option<u64>) -> Result<String, flow::error::FlowError> {
    let prog = load_program(src, "<audit>")?;
    let mut checker = TypeChecker::new();
    checker.check(&prog)?;
    let mut enum_names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    enum_names.sort();
    enum_names.dedup();
    let result_tid = enum_names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    let mut out = Vec::<u8>::new();
    let mut vm = FlowVM::new(policy, &mut out);
    vm.result_type_id = result_tid;
    if let Some(steps) = max_steps {
        vm.set_max_steps(steps);
    }
    vm.run(&module)?;
    Ok(String::from_utf8(out).unwrap())
}

#[test]
fn test_regression_relenv_shadowing_is_sound() {
    for src in [
        r#"
fn s1(v: Int, lo: Int, hi: Int) -> Int
  require lo <= hi
  ensure result >= lo && result <= hi
{
  let lo = 9999
  lo
}
"#,
        r#"
fn s2(v: Int, lo: Int, hi: Int) -> Int
  require lo <= hi
  ensure result >= lo && result <= hi
{
  if v < lo { let hi = -999
    hi } else { lo }
}
"#,
        r#"
fn s3(v: Int, lo: Int, hi: Int) -> Int
  require lo <= hi
  ensure result <= hi
{
  let lo = v
  lo
}
"#,
    ] {
        let proofs = check(src).unwrap();
        assert!(
            !proofs.iter().any(|(_, k, st)| k == "ensure" && *st == "proven"),
            "false proof in {:?}: {:?}",
            src,
            proofs
        );
    }
}

#[test]
fn test_regression_i64_overflow_not_falsely_proven() {
    let proofs = check(r#"
fn ovf(x: Int) -> Int
  require x > 0
  ensure result > 0
{
  x + 1
}
"#).unwrap();
    assert!(!proofs.iter().any(|(_, k, st)| k == "ensure" && *st == "proven"), "{:?}", proofs);
}

#[test]
fn test_regression_deep_nesting_returns_p008() {
    let deep = format!("{}{}{}", "(".repeat(300), "1", ")".repeat(300));
    let err = check(&deep).unwrap_err();
    assert_eq!(err.code, "P008");

    let deep_if = format!("{}{}{}", "if true { ".repeat(250), "1", " } else { 0 }".repeat(250));
    let err2 = check(&deep_if).unwrap_err();
    assert_eq!(err2.code, "P008");
}

#[test]
fn test_regression_range_oom_and_fuel_guard() {
    let err_oom = run_with("print(str(len(range(0, 1000000000))))\n", CapabilityPolicy::deny_all(), None).unwrap_err();
    assert_eq!(err_oom.code, "R002");

    let err_fuel = run_with("print(str(len(range(0, 50000))))\n", CapabilityPolicy::deny_all(), Some(500)).unwrap_err();
    assert_eq!(err_fuel.code, "R007");
}

#[cfg(feature = "sqlite")]
#[test]
fn test_regression_sqlite_attach_blocked() {
    let tmp = std::env::temp_dir().join("flow_attach_escape_test.db");
    let _ = std::fs::remove_file(&tmp);
    let tmp_str = tmp.to_string_lossy().replace('\\', "/");
    let src = format!(
        "import \"std/sqlite\"\nprint(str(db_exec(\":memory:\", \"ATTACH DATABASE '{}' AS e;\")))\n",
        tmp_str
    );
    let policy = CapabilityPolicy::deny_all().with_db_dirs(vec![":memory:".to_string()]);
    let out = run_with(&src, policy, None).unwrap();
    assert!(out.contains("Err("), "expected ATTACH to fail, got {}", out);
    assert!(!tmp.exists(), "ATTACH escaped :memory: and created {:?}", tmp);
}
