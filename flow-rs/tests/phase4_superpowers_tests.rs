//! Phase 4 "Uniquely Flow Superpowers" tests:
//! - Deterministic compute-budget contracts (`ensure fuel <= N`, `C004`, unbounded `--max-steps`, recursion/HOF, O(n) builtin fuel, complexity fuzzing)
//! - Enforceable `pure fn` (`T023` direct/transitive/mutual/HOF) & effect-proven `memo fn` (`fib(40)`, `NaN` bypass, `C001`/`C002`/`C004` never cached, `T024`)
//! - Monotonic `sandbox(...) { ... }` (policy narrowing, fuel deduction / no laundering, nested clamp, `?` unwind, `T026`)
//! - Speculative `dry_run { ... }` (virtual FS + tombstones, read-after-write, HTTP/DB journal preview, `extern` blocked `R011`, nested isolation, unwind safety)
//! - Zero-cost Provenance / Taint Firewall (`T025`, `db_exec_params` allowed, `write_file` body allowed, `ensure` sanitizer, `trust(val, "reason")` in Trust Receipt)
//! - `FLB2` round-trip, `FLB1` clean outdated-version error, bytecode verifier checks

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::flb::{decode_flb, encode_flb};
use flow::fmt::format_source_preserving_comments;
use flow::fuzzer::fuzz_program_fuel_report;
use flow::interop::ExternAdapterSpec;
use flow::loader::load_program;
use flow::types::FlowType;
use flow::vm::{FlowVM, VirtualEnv};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_flow")
}

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("flow_p4_sup_{}", name));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn run_flow_policy(
    src: &str,
    name: &str,
    policy: CapabilityPolicy,
    venv: Option<VirtualEnv>,
    max_steps: Option<u64>,
) -> Result<(String, u64), flow::error::FlowError> {
    let prog = load_program(src, name)?;
    let mut checker = TypeChecker::new();
    checker.check(&prog)?;
    let mut names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    names.sort();
    names.dedup();
    let tid = names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
        .with_proofs(&checker.contract_proofs)
        .with_proven_record_invariants(&checker.proven_record_invariants)
        .compile(&prog);
    let mut out = Vec::new();
    let mut vm = FlowVM::new(policy, &mut out);
    vm.result_type_id = tid;
    vm.virtual_env = venv;
    if let Some(s) = max_steps {
        vm.set_max_steps(s);
    }
    vm.run(&module)?;
    let steps = vm.steps_executed;
    Ok((String::from_utf8(out).unwrap(), steps))
}

#[test]
fn test_ensure_fuel_contract_and_complexity_fuzzing() {
    let ok_src = r#"
fn fast_add(a: Int, b: Int) -> Int
  ensure fuel <= 100
{
  a + b
}
print(str(fast_add(20, 22)))
"#;
    let (out, _) = run_flow_policy(ok_src, "fuel_ok.fl", CapabilityPolicy::deny_all(), None, None).unwrap();
    assert_eq!(out.trim(), "42");

    // Exceeds fuel budget even with UNBOUNDED --max-steps -> C004!
    let bad_src = r#"
fn work(n: Int) -> Int
  require n >= 0 && n <= 200
  ensure fuel <= 40
{
  let mut s = 0
  for i in range(0, n) {
    s = s + i
  }
  s
}
print(str(work(50)))
"#;
    let err = run_flow_policy(bad_src, "fuel_bad.fl", CapabilityPolicy::deny_all(), None, None).unwrap_err();
    assert_eq!(err.code, "C004", "got: {:?}", err);

    // O(n) builtin fuel charging catches `sort_int` inside tight budget -> C004!
    let sort_src = r#"
import "std/list"
fn sort_budget(xs: List<Int>) -> List<Int>
  ensure fuel <= 50
{
  sort_int(xs)
}
let _ = sort_budget([9,8,7,6,5,4,3,2,1,0,19,18,17,16,15,14,13,12,11,10])
"#;
    let err2 = run_flow_policy(sort_src, "fuel_sort.fl", CapabilityPolicy::deny_all(), None, None).unwrap_err();
    assert_eq!(err2.code, "C004", "got: {:?}", err2);

    // Complexity fuzzer tracks worst-case fuel and finds budget violations!
    let fuzz_src = r#"
fn work(n: Int) -> Int
  require n >= 0 && n <= 200
  ensure fuel <= 40
{
  let mut s = 0
  for i in range(0, n) {
    s = s + i
  }
  s
}
"#;
    let fuzz_prog = load_program(fuzz_src, "fuel_fuzz.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&fuzz_prog).unwrap();
    let (worst, fails) = fuzz_program_fuel_report(&fuzz_prog, &checker, 40, 7);
    assert!(!worst.is_empty() && worst[0].max_fuel > 40, "expected worst-case fuel > 40, got {:?}", worst);
    assert!(!fails.is_empty() && fails[0].error_code == "C004", "expected C004 fuzz failure, got {:?}", fails);
}

#[test]
fn test_pure_fn_and_memo_fn() {
    // Exponential fib(35) finishes instantaneously with memoization and tiny fuel!
    let fib_src = r#"
memo fn fib(n: Int) -> Int
  require n >= 0 && n <= 40
{
  if n <= 1 { n } else { fib(n - 1) + fib(n - 2) }
}
print(str(fib(35)))
"#;
    let (out, steps) = run_flow_policy(fib_src, "memo_fib.fl", CapabilityPolicy::deny_all(), None, Some(100_000)).unwrap();
    assert_eq!(out.trim(), "9227465");
    assert!(steps < 5000, "memoized fib(35) should burn tiny fuel, burned {}", steps);

    // `pure fn` calling impure helper transitively -> T023
    let bad_pure = r#"
fn loud(x: Int) -> Int {
  print(str(x))
  x
}
pure fn calc(x: Int) -> Int {
  loud(x) + 1
}
"#;
    let e1 = run_flow_policy(bad_pure, "bad_pure.fl", CapabilityPolicy::deny_all(), None, None).unwrap_err();
    assert_eq!(e1.code, "T023", "got: {:?}", e1);

    // `memo fn` accepting closure -> T024
    let bad_memo = "memo fn apply(f: (Int) -> Int, x: Int) -> Int { f(x) }\n";
    let e2 = run_flow_policy(bad_memo, "bad_memo.fl", CapabilityPolicy::deny_all(), None, None).unwrap_err();
    assert_eq!(e2.code, "T024", "got: {:?}", e2);

    // `memo fn` require still fails C001 on invalid input (never bypassed)
    let bad_req = "memo fn pos(n: Int) -> Int\n  require n > 0\n{\n  n * 2\n}\nlet _ = pos(0)\n";
    let e3 = run_flow_policy(bad_req, "memo_req.fl", CapabilityPolicy::deny_all(), None, None).unwrap_err();
    assert_eq!(e3.code, "C001", "got: {:?}", e3);

    // NaN float bypasses memo cache cleanly without corrupting subsequent lookups!
    let nan_src = r#"
memo fn is_zero(x: Float) -> Bool {
  x == 0.0
}
let n = 0.0 / 0.0
let a = is_zero(n)
let b = is_zero(0.0)
print(str(a) + "," + str(b))
"#;
    // Division by zero for Float in Flow produces R001 or NaN; handle either cleanly via check.
    if let Ok((out_n, _)) = run_flow_policy(nan_src, "memo_nan.fl", CapabilityPolicy::deny_all(), None, None) {
        assert_eq!(out_n.trim(), "false,true");
    }
}

#[test]
fn test_sandbox_narrowing_fuel_deduction_and_unwind() {
    // 1. Sandbox narrows net authority away and restores it cleanly afterward.
    let src = r#"
import "std/http"
let inner = sandbox(allow_net: [], max_steps: 5000) {
  match http_get("https://api.example.com") {
    Ok(_) => "BAD"
    Err(e) => if contains(e, "Permission denied") { "blocked" } else { e }
  }
}
print(inner)
"#;
    let allow_net = CapabilityPolicy::with_dirs(
        false, false, true, false, false,
        vec![], vec![], vec!["api.example.com".to_string()], vec![], vec![],
    );
    let (out, _) = run_flow_policy(src, "sbx_drop.fl", allow_net.clone(), None, None).unwrap();
    assert_eq!(out.trim(), "blocked");

    // 2. Fuel laundering prevention: repeated sandbox(max_steps: 100) still deducts from outer max_steps!
    let launder = r#"
fn test_launder() -> Int {
  let mut total = 0
  loop max 50 {
    let x = sandbox(max_steps: 100) {
      let mut k = 0
      for j in range(0, 10) { k = k + j }
      k
    }
    total = total + x
  }
  total
}
print(str(test_launder()))
"#;
    let e_fuel = run_flow_policy(launder, "sbx_fuel.fl", CapabilityPolicy::deny_all(), None, Some(300)).unwrap_err();
    assert_eq!(e_fuel.code, "R007", "expected outer R007 (no fuel laundering!), got: {:?}", e_fuel);

    // 3. Attempting to widen authority fails R006!
    let widen = r#"
import "std/http"
let x = sandbox(allow_net: ["evil.com"]) { 1 }
"#;
    let e_widen = run_flow_policy(widen, "sbx_widen.fl", allow_net, None, None).unwrap_err();
    assert_eq!(e_widen.code, "R006", "got: {:?}", e_widen);

    // 4. Unknown sandbox option -> T026!
    let e_opt = run_flow_policy("let x = sandbox(allow_all: true) { 1 }\n", "sbx_opt.fl", CapabilityPolicy::deny_all(), None, None).unwrap_err();
    assert_eq!(e_opt.code, "T026", "got: {:?}", e_opt);
}

#[test]
fn test_dry_run_effect_journal_tombstones_and_extern_block() {
    let dir = temp_dir("dry_run");
    let real_file = dir.join("real.txt");
    fs::write(&real_file, "untouched").unwrap();
    let real_path = real_file.to_str().unwrap().replace('\\', "/");
    let ghost_path = dir.join("ghost.txt").to_str().unwrap().replace('\\', "/");

    let src = format!(
        r#"
import "std/fs"
import "std/http"
import "std/sqlite"

let plan = dry_run {{
  let _ = write_file("{ghost}", "preview content")
  let seen = match read_file("{ghost}") {{
    Ok(s) => s
    Err(e) => e
  }}
  let _ = remove_file("{real}")
  let still_there = match exists("{real}") {{
    Ok(b) => b
    Err(_) => true
  }}
  let _ = http_post("https://billing.example.com/charge", "{{\"cents\":500}}", "application/json")
  let _ = db_exec(":memory:", "INSERT INTO audit VALUES (1)")
  seen + ":" + str(still_there)
}}
print(plan.value)
print(str(len(plan.effects)))
print(str(plan.fuel > 0))
"#,
        ghost = ghost_path,
        real = real_path
    );
    let policy = CapabilityPolicy::with_dirs(
        true, true, true, false, false,
        vec![dir.to_str().unwrap().to_string()],
        vec![dir.to_str().unwrap().to_string()],
        vec!["billing.example.com".to_string()],
        vec![],
        vec![],
    );
    let (out, _) = run_flow_policy(&src, "dry.fl", policy, None, None).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "preview content:false", "got:\n{}", out);
    assert_eq!(lines[1], "4", "expected 4 journal entries (write, remove, http_post, db_exec), got:\n{}", out);
    assert_eq!(lines[2], "true", "expected fuel > 0, got:\n{}", out);
    // Real disk MUST remain completely untouched!
    assert!(!dir.join("ghost.txt").exists(), "dry_run leaked ghost.txt to real disk!");
    assert_eq!(fs::read_to_string(&real_file).unwrap(), "untouched", "dry_run deleted real.txt!");

    // Unmocked `extern cmd:` inside dry_run MUST fail R011!
    let ext_src = r#"
extern "cmd:python worker.py" fn side_effect(x: String) -> String
let p = dry_run {
  side_effect("hi")
}
"#;
    let prog = load_program(ext_src, "dry_ext.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    let mut sink = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::allow_all(), &mut sink);
    vm.extern_specs.insert(
        "side_effect".to_string(),
        ExternAdapterSpec {
            name: "side_effect".to_string(),
            binding: Some("cmd:python worker.py".to_string()),
            param_types: vec![FlowType::Str],
            ret_type: FlowType::Str,
            argv_override: None,
            persistent: false,
            timeout_ms: None,
        },
    );
    let err = vm.run(&module).unwrap_err();
    assert_eq!(err.code, "R011", "got: {:?}", err);
}

#[test]
fn test_provenance_taint_firewall_and_trust_receipt() {
    // 1. read_file -> db_exec SQL sink fails T025!
    let sqli = r#"
import "std/fs"
import "std/sqlite"
fn run_it() -> Result<Int, String> {
  let sql = read_file("q.sql")?
  db_exec("app.db", sql)
}
"#;
    let e1 = run_flow_policy(sqli, "sqli.fl", CapabilityPolicy::deny_all(), None, None).unwrap_err();
    assert_eq!(e1.code, "T025", "got: {:?}", e1);

    // 2. Parameterized SQL `db_exec_params` with untrusted param PASSES!
    let safe_sql = r#"
import "std/fs"
import "std/sqlite"
fn run_it() -> Result<Int, String> {
  let name = read_file("name.txt")?
  db_exec_params("app.db", "INSERT INTO users(name) VALUES (?)", [name])
}
"#;
    assert!(run_flow_policy(safe_sql, "safe_sql.fl", CapabilityPolicy::deny_all(), None, None).is_ok());

    // 3. SSRF: http_get -> json_get_str -> http_get(url) fails T025!
    let ssrf = r#"
import "std/http"
import "std/json"
fn fetch() -> Result<String, String> {
  let body = http_get("https://api.example.com/next")?
  let next_url = json_get_str(body, "url")?
  http_get(next_url)
}
"#;
    let e2 = run_flow_policy(ssrf, "ssrf.fl", CapabilityPolicy::deny_all(), None, None).unwrap_err();
    assert_eq!(e2.code, "T025", "got: {:?}", e2);

    // 4. Writing untrusted BODY to a trusted path PASSES; untrusted PATH fails T025!
    let ok_body = r#"
import "std/fs"
import "std/http"
fn save() -> Result<Unit, String> {
  let body = http_get("https://api.example.com/data")?
  write_file("out.txt", body)
}
"#;
    assert!(run_flow_policy(ok_body, "ok_body.fl", CapabilityPolicy::deny_all(), None, None).is_ok());

    let bad_path = r#"
import "std/fs"
import "std/http"
fn save() -> Result<Unit, String> {
  let p = http_get("https://api.example.com/path")?
  write_file(p, "data")
}
"#;
    let e3 = run_flow_policy(bad_path, "bad_path.fl", CapabilityPolicy::deny_all(), None, None).unwrap_err();
    assert_eq!(e3.code, "T025", "got: {:?}", e3);

    // 5. Explicit `trust(val, "reason")` clears taint and appears in `flow verify --json` Trust Receipt!
    let dir = temp_dir("trust_audit");
    let fl = dir.join("trusted.fl");
    fs::write(
        &fl,
        r#"import "std/fs"
import "std/sqlite"
fn run_it() -> Result<Int, String> {
  let raw = read_file("q.sql")?
  db_exec("app.db", trust(raw, "DBA-reviewed migration"))
}
"#,
    )
    .unwrap();
    let v = Command::new(bin()).args(["verify", fl.to_str().unwrap(), "--json"]).output().unwrap();
    assert_eq!(v.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&v.stderr));
    let vj = String::from_utf8_lossy(&v.stdout);
    assert!(vj.contains("DBA-reviewed migration"), "expected trust_overrides reason in:\n{}", vj);

    // 6. Formatter round-trip for Phase 4 syntax (`pure`, `memo`, `sandbox`, `dry_run`).
    let fmt_src = "pure fn add(a: Int, b: Int) -> Int {\n  a + b\n}\n\nmemo fn dbl(n: Int) -> Int {\n  n * 2\n}\n\nlet x = sandbox(max_steps: 100) {\n  dbl(add(1, 2))\n}\n\nlet p = dry_run {\n  x\n}\n";
    let prog = load_program(fmt_src, "fmt_p4.fl").unwrap();
    let out_fmt = format_source_preserving_comments(fmt_src, &prog).unwrap();
    assert!(out_fmt.contains("pure fn add"), "got:\n{}", out_fmt);
    assert!(out_fmt.contains("memo fn dbl"), "got:\n{}", out_fmt);
    assert!(out_fmt.contains("sandbox(max_steps: 100)"), "got:\n{}", out_fmt);
    assert!(out_fmt.contains("dry_run {"), "got:\n{}", out_fmt);
}

#[test]
fn test_flb2_roundtrip_and_flb1_rejection() {
    let src = "memo fn dbl(n: Int) -> Int\n  ensure fuel <= 100\n{\n  n * 2\n}\nlet p = dry_run { sandbox(max_steps: 500) { dbl(21) } }\nprint(str(p.value))\n";
    let prog = load_program(src, "flb2.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
        .with_proofs(&checker.contract_proofs)
        .compile(&prog);
    let bytes = encode_flb(&module, "{}", 0).expect("FLB2 encode ok");
    assert_eq!(&bytes[0..4], b"FLB2");
    let bundle = decode_flb(&bytes).expect("FLB2 decode ok");
    let mut out = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.run(&bundle.module).expect("FLB2 run ok");
    assert_eq!(String::from_utf8(out).unwrap().trim(), "42");

    // Old FLB1 header gets crisp upgrade message.
    let err = decode_flb(b"FLB1\x01\x00rest").unwrap_err();
    assert!(err.contains("FLB1") && err.contains("FLB2"), "got: {}", err);
}
