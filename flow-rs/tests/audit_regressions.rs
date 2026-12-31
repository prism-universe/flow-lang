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

#[test]
fn test_regression_i64_min_literal_and_scientific_floats() {
    let src = r#"
let m = -9223372036854775808
let a = 1e-5
let b = 1.0e300
let c = 2E+3
print(str(m))
print(str(a > 0.0))
print(str(b > 1.0e299))
print(str(c == 2000.0))
"#;
    let out = run_with(src, CapabilityPolicy::deny_all(), None).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec!["-9223372036854775808", "true", "true", "true"]);
}

#[test]
fn test_regression_deep_unary_nesting_returns_p008() {
    let deep_neg = format!("{}{}", "-".repeat(100), "1");
    let err = check(&deep_neg).unwrap_err();
    assert_eq!(err.code, "P008");

    let deep_not = format!("{}{}", "!".repeat(100), "true");
    let err2 = check(&deep_not).unwrap_err();
    assert_eq!(err2.code, "P008");
}

#[test]
fn test_regression_json_depth_and_escapes() {
    let src = r#"
import "std/json"
let deep = "["
fn repeat_str(s: String, n: Int) -> String {
  if n <= 0 { "" } else { s + repeat_str(s, n - 1) }
}
let nested = repeat_str("[", 100) + repeat_str("]", 100)
print(str(json_valid(nested)))
let decoded = match json_get_str("{\"a\":\"\\u0041\\b\\f\\uD83D\\uDE00\"}", "a") {
  Ok(v) => v
  Err(e) => "ERR:" + e
}
print(str(len_str(decoded) > 0))
print(decoded)
"#;
    let out = run_with(src, CapabilityPolicy::deny_all(), None).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "false");
    assert_eq!(lines[1], "true");
    assert_eq!(lines[2], "A\u{0008}\u{000c}\u{1F600}");
}

#[test]
fn test_regression_abs_int_i64_min_returns_r001() {
    let err = run_with(
        "import \"std/math\"\nprint(str(abs_int(-9223372036854775808)))\n",
        CapabilityPolicy::deny_all(),
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, "R001");
    let ok = run_with(
        "import \"std/math\"\nprint(str(abs_int(-42)))\n",
        CapabilityPolicy::deny_all(),
        None,
    )
    .unwrap();
    assert_eq!(ok.trim(), "42");
}
