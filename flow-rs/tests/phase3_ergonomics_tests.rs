//! Phase 3 "Hybrid Ergonomics & Valid-by-Construction Data" tests:
//! - Local `let mut` reassignment, shadowing, `T020` immutability / top-level / field-mutation rejections, `T021` closure capture rejection
//! - Copy-on-update records `User { ..u, age: ... }` (base evaluated once, generics, duplicate field, invariant re-check)
//! - Fuel-metered `for x in xs` (empty list, `continue` to increment, `range(a, b)` zero-alloc fast path, prover soundness widening, `T022`)
//! - Bounded `loop max N { ... } else { ... }` (`max 0`, negative `max`, `break` value matching `else`, `max` evaluated once, `?` inside loop, fuel `R007`)
//! - Declarative record invariants (`type Port { value: Int; require ... }`: static `C003`, runtime `C003`, elided proven check, relational `Range`, JSON Schema bounds, `interop.rs` JSON validation)
//! - `flow fmt` round-trip of all Phase 3 syntax

use flow::bind::emit_json_schema;
use flow::bytecode::disassemble;
use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::fmt::format_source_preserving_comments;
use flow::interop::validate_record_invariants;
use flow::loader::load_program;
use flow::vm::{FlowVM, RecordData, Value};
use std::rc::Rc;

fn run_flow(src: &str, name: &str, max_steps: Option<u64>) -> Result<String, flow::error::FlowError> {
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
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.result_type_id = tid;
    if let Some(s) = max_steps {
        vm.set_max_steps(s);
    }
    vm.run(&module)?;
    Ok(String::from_utf8(out).unwrap())
}

#[test]
fn test_let_mut_and_safety_boundaries() {
    let ok_src = r#"
fn accumulate(n: Int) -> Int
  require n >= 0
{
  let mut total = 0
  total = total + n
  total = total * 2
  let total = total + 1
  total
}
print(str(accumulate(20)))
"#;
    assert_eq!(run_flow(ok_src, "mut_ok.fl", None).unwrap().trim(), "41");

    // Reassigning immutable `let` -> T020
    let e1 = run_flow("fn f() -> Int {\n  let x = 1\n  x = 2\n  x\n}\n", "imm.fl", None).unwrap_err();
    assert_eq!(e1.code, "T020", "got: {:?}", e1);

    // Top-level `let mut` -> T020
    let e2 = run_flow("let mut g = 1\n", "top_mut.fl", None).unwrap_err();
    assert_eq!(e2.code, "T020", "got: {:?}", e2);

    // Field mutation -> T020
    let e3 = run_flow("type U { age: Int }\nfn f(u: U) -> U {\n  u.age = 2\n  u\n}\n", "fld_mut.fl", None).unwrap_err();
    assert_eq!(e3.code, "T020", "got: {:?}", e3);

    // Closure capturing `let mut` -> T021
    let e4 = run_flow("fn f() -> Int {\n  let mut x = 1\n  let c = || => x + 1\n  c()\n}\n", "cap_mut.fl", None).unwrap_err();
    assert_eq!(e4.code, "T021", "got: {:?}", e4);

    // Shadowing `let mut` with immutable `let` prevents subsequent reassignment -> T020
    let e5 = run_flow("fn f() -> Int {\n  let mut x = 1\n  let x = 2\n  x = 3\n  x\n}\n", "shd.fl", None).unwrap_err();
    assert_eq!(e5.code, "T020", "got: {:?}", e5);

    // Reassignment inside branch MUST NOT let prover keep stale pre-branch value!
    let sound_src = r#"
fn tricky(flag: Bool) -> Int
  ensure result == 1
{
  let mut x = 1
  if flag {
    x = 99
  }
  x
}
print(str(tricky(true)))
"#;
    let e6 = run_flow(sound_src, "sound_branch.fl", None).unwrap_err();
    assert_eq!(e6.code, "C002", "expected runtime C002 (NOT falsely proven!), got: {:?}", e6);
}

#[test]
fn test_record_copy_on_update_and_base_evaluated_once() {
    let src = r#"
type User { name: String, age: Int, role: String }
type Box<T> { value: T }

fn bump_calls(xs: List<Int>) -> User {
  print("base")
  User { name: "Ada", age: len(xs), role: "admin" }
}

let u = User { ..bump_calls([1, 2, 3]), age: 30 }
print(u.name + ":" + str(u.age) + ":" + u.role)
let b = Box { value: 10 }
let b2 = Box { ..b, value: 99 }
print(str(b.value) + "->" + str(b2.value))
"#;
    let out = run_flow(src, "rec_upd.fl", None).unwrap();
    // "base" MUST be printed exactly ONCE even though 2 fields come from base.
    assert_eq!(out.lines().collect::<Vec<_>>(), vec!["base", "Ada:30:admin", "10->99"]);

    // Generic record update cannot change type argument -> T002
    let bad = "type Box<T> { value: T }\nlet b = Box { value: 1 }\nlet b2 = Box { ..b, value: \"no\" }\n";
    let err = run_flow(bad, "bad_gupd.fl", None).unwrap_err();
    assert_eq!(err.code, "T002", "got: {:?}", err);

    // `..base` not first -> P001
    let bad2 = "type U { a: Int, b: Int }\nlet u = U { a: 1, b: 2 }\nlet u2 = U { a: 3, ..u }\n";
    let err2 = run_flow(bad2, "bad_pos.fl", None).unwrap_err();
    assert_eq!(err2.code, "P001", "got: {:?}", err2);
}

#[test]
fn test_for_loops_range_fast_path_continue_break_and_prover_widening() {
    let src = r#"
fn sum_odds(n: Int) -> Int {
  let mut acc = 0
  for i in range(0, n) {
    if i % 2 == 0 {
      continue
    }
    acc = acc + i
  }
  acc
}

fn first_over_ten(xs: List<Int>) -> Int {
  let mut found = -1
  for x in xs {
    if x > 10 {
      found = x
      break
    }
  }
  found
}

fn count_empty() -> Int {
  let mut empty_count = 0
  for _z in range(5, 2) {
    empty_count = empty_count + 1
  }
  empty_count
}

print(str(sum_odds(10)))
print(str(first_over_ten([2, 8, 15, 30])))
print(str(count_empty()))
"#;
    let out = run_flow(src, "for_ok.fl", None).unwrap();
    assert_eq!(out.lines().collect::<Vec<_>>(), vec!["25", "15", "0"]);

    // Break with value inside `for` -> T022
    let e1 = run_flow("fn f(xs: List<Int>) -> Int {\n  for x in xs { break x }\n  0\n}\n", "for_brk.fl", None).unwrap_err();
    assert_eq!(e1.code, "T022", "got: {:?}", e1);

    // Break inside lambda inside loop -> T022
    let e2 = run_flow("fn f(xs: List<Int>) -> Unit {\n  for x in xs {\n    let g = || => break\n    g()\n  }\n}\n", "lam_brk.fl", None).unwrap_err();
    assert_eq!(e2.code, "T022", "got: {:?}", e2);

    // Prover must widen `sum` after `for` loop so `ensure result == 0` fails runtime C002 (never falsely proven).
    let e3 = run_flow("fn f(xs: List<Int>) -> Int\n  ensure result == 0\n{\n  let mut s = 0\n  for x in xs { s = s + x }\n  s\n}\nprint(str(f([1, 2])))\n", "for_sound.fl", None).unwrap_err();
    assert_eq!(e3.code, "C002", "got: {:?}", e3);
}

#[test]
fn test_loop_max_else_retry_and_fuel() {
    let src = r#"
fn retry_demo(target: Int) -> String {
  let mut attempt = 0
  loop max 5 {
    attempt = attempt + 1
    if attempt == target {
      break "hit:" + str(attempt)
    }
  } else {
    "exhausted:" + str(attempt)
  }
}

fn find_or_err(limit: Int) -> Result<Int, String> {
  let mut i = 0
  let v = loop max limit {
    i = i + 1
    if i == 3 {
      let ok_v: Result<Int, String> = Ok(i * 10)
      break ok_v?
    }
  } else {
    -1
  }
  Ok(v)
}

let zero = loop max 0 {
  break 99
} else {
  7
}

print(retry_demo(3))
print(retry_demo(9))
print(str(zero))
match find_or_err(5) {
  Ok(v) => print(str(v))
  Err(e) => print("err:" + e)
}
"#;
    let out = run_flow(src, "loop_ok.fl", None).unwrap();
    assert_eq!(out.lines().collect::<Vec<_>>(), vec!["hit:3", "exhausted:5", "7", "30"]);

    // Negative static bound -> C001
    let e1 = run_flow("let x = loop max -1 { break 1 } else { 0 }\n", "neg_l.fl", None).unwrap_err();
    assert_eq!(e1.code, "C001", "got: {:?}", e1);

    // Negative dynamic bound -> C001 at runtime
    let e2 = run_flow("fn f(n: Int) -> Int {\n  loop max n { break 1 } else { 0 }\n}\nprint(str(f(-3)))\n", "neg_dyn.fl", None).unwrap_err();
    assert_eq!(e2.code, "C001", "got: {:?}", e2);

    // Break value mismatch with else -> T022
    let e3 = run_flow("let x = loop max 3 { break \"hi\" } else { 0 }\n", "brk_mis.fl", None).unwrap_err();
    assert_eq!(e3.code, "T022", "got: {:?}", e3);

    // Fuel limit R007 still stops large loop
    let e4 = run_flow("fn spin() -> Int {\n  let mut i = 0\n  loop max 1000000 { i = i + 1 }\n  i\n}\nprint(str(spin()))\n", "fuel_l.fl", Some(200)).unwrap_err();
    assert_eq!(e4.code, "R007", "got: {:?}", e4);
}

#[test]
fn test_record_invariants_static_runtime_elision_schema_and_interop() {
    let src = r#"
type Port {
  value: Int
  require value >= 1 && value <= 65535
}

type Range {
  lo: Int
  hi: Int
  require lo <= hi
}

fn make_port(n: Int) -> Port {
  Port { value: n }
}

let p = Port { value: 443 }
let p2 = make_port(8080)
let r = Range { lo: 1, hi: 10 }
print(str(p.value) + "," + str(p2.value) + "," + str(r.hi))
"#;
    assert_eq!(run_flow(src, "inv_ok.fl", None).unwrap().trim(), "443,8080,10");

    // Static violation on literal -> C003
    let bad_lit = "type Port {\n  value: Int\n  require value >= 1 && value <= 65535\n}\nlet p = Port { value: 0 }\n";
    let e1 = run_flow(bad_lit, "inv_lit.fl", None).unwrap_err();
    assert_eq!(e1.code, "C003", "got: {:?}", e1);

    // Runtime violation via function param -> C003
    let bad_rt = "type Port {\n  value: Int\n  require value >= 1 && value <= 65535\n}\nfn mk(n: Int) -> Port { Port { value: n } }\nlet p = mk(70000)\n";
    let e2 = run_flow(bad_rt, "inv_rt.fl", None).unwrap_err();
    assert_eq!(e2.code, "C003", "got: {:?}", e2);

    // Record copy-on-update breaking invariant -> C003
    let bad_upd = "type Port {\n  value: Int\n  require value >= 1 && value <= 65535\n}\nlet p = Port { value: 80 }\nlet bad = Port { ..p, value: -1 }\n";
    let e3 = run_flow(bad_upd, "inv_upd.fl", None).unwrap_err();
    assert_eq!(e3.code, "C003", "got: {:?}", e3);

    // Proven literal invariant elides runtime CheckRequire in bytecode!
    let proven_src = "type Port {\n  value: Int\n  require value >= 1 && value <= 65535\n}\nlet p = Port { value: 80 }\n";
    let prog = load_program(proven_src, "inv_elide.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let module = BytecodeCompiler::new(checker.variant_infos.clone(), checker.record_fields.clone())
        .with_proofs(&checker.contract_proofs)
        .with_proven_record_invariants(&checker.proven_record_invariants)
        .compile(&prog);
    let dis = disassemble(&module.main_code, 0);
    assert!(!dis.contains("CheckRequire"), "expected elided invariant CheckRequire, got:\n{}", dis);

    // JSON Schema includes minimum/maximum extracted from Port invariant!
    let schema = emit_json_schema(&prog, &checker);
    assert!(schema.contains("\"minimum\":1"), "got:\n{}", schema);
    assert!(schema.contains("\"maximum\":65535"), "got:\n{}", schema);

    // Interop boundary rejects decoded record violating invariant!
    let bad_rec = Value::Record(Box::new(RecordData {
        type_id: 0,
        type_name: Rc::from("Port"),
        field_names: Rc::from(vec!["value".to_string()]),
        fields: vec![Value::Int(99999)],
    }));
    assert!(validate_record_invariants(&bad_rec, &checker.record_invariants).is_err());

    let ok_rec = Value::Record(Box::new(RecordData {
        type_id: 0,
        type_name: Rc::from("Port"),
        field_names: Rc::from(vec!["value".to_string()]),
        fields: vec![Value::Int(443)],
    }));
    assert!(validate_record_invariants(&ok_rec, &checker.record_invariants).is_ok());
}

#[test]
fn test_fmt_roundtrip_phase3_syntax() {
    let src = r#"type Port {
  value: Int
  require value >= 1 && value <= 65535
}

fn demo(xs: List<Int>, p: Port) -> Int {
  let mut acc = 0
  for x in xs {
    if x < 0 {
      continue
    }
    acc = acc + x
  }
  let p2 = Port { ..p, value: 80 }
  let res = loop max 3 {
    break acc + p2.value
  } else {
    0
  }
  res
}
"#;
    let prog = load_program(src, "fmt_p3.fl").unwrap();
    let formatted = format_source_preserving_comments(src, &prog).unwrap();
    assert!(formatted.contains("require value >= 1 && value <= 65535"), "got:\n{}", formatted);
    assert!(formatted.contains("let mut acc = 0"), "got:\n{}", formatted);
    assert!(formatted.contains("for x in xs"), "got:\n{}", formatted);
    assert!(formatted.contains("Port { ..p, value: 80 }"), "got:\n{}", formatted);
    assert!(formatted.contains("loop max 3"), "got:\n{}", formatted);
    let reparsed = load_program(&formatted, "fmt_p3_2.fl").unwrap();
    let mut c2 = TypeChecker::new();
    c2.check(&reparsed).expect("formatted Phase 3 code must re-parse and type-check");
}
