//! Tests for VM fast paths, compact Value layout, and proven-contract elision.

use std::mem::size_of;

use flow::bytecode::{Constant, OpCode};
use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::loader::load_program;
use flow::vm::{FlowVM, Value};

fn compile_checked(src: &str) -> (flow::compiler::CompiledModule, TypeChecker, u16) {
    let program = load_program(src, "test.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&program).unwrap();
    let mut enum_names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    enum_names.sort();
    enum_names.dedup();
    let result_tid = enum_names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let module = BytecodeCompiler::new(checker.variant_infos.clone(), checker.record_fields.clone())
        .with_proofs(&checker.contract_proofs)
        .compile(&program);
    (module, checker, result_tid)
}

fn find_fn_code<'a>(main: &'a flow::bytecode::CodeObject, name: &str) -> &'a flow::bytecode::CodeObject {
    for c in &main.constants {
        if let Constant::Code(code) = c {
            if code.name == name {
                return code;
            }
        }
    }
    panic!("function '{}' not found in compiled module", name);
}

#[test]
fn value_size_stays_compact() {
    assert!(
        size_of::<Value>() <= 48,
        "Value grew too large: {} bytes",
        size_of::<Value>()
    );
}

#[test]
fn proven_ensure_contracts_are_elided() {
    let src = r#"
fn clamp(val: Int, lo: Int, hi: Int) -> Int
  require lo <= hi
  ensure result >= lo && result <= hi
{
  if val < lo { lo } else if val > hi { hi } else { val }
}

fn identity_check(n: Int) -> Int
  ensure result == n
{
  n
}

fn mixed(x: Int) -> Int
  ensure result >= 0
  ensure result % 2 == 0
{
  if x < 0 { 0 } else { x }
}

clamp(150, 0, 100)
"#;
    let (module, checker, result_tid) = compile_checked(src);
    let clamp_proofs: Vec<_> = checker
        .contract_proofs
        .iter()
        .filter(|p| p.fn_name == "clamp" && p.kind == "ensure")
        .collect();
    assert_eq!(clamp_proofs.len(), 1);
    assert_eq!(clamp_proofs[0].status, "proven");

    let clamp_code = find_fn_code(&module.main_code, "clamp");
    assert_eq!(
        clamp_code.ops.iter().filter(|op| matches!(op, OpCode::CheckEnsure(_))).count(),
        0,
        "proven ensure in clamp() should be elided"
    );
    assert!(clamp_code.ensure_ip.is_none());
    assert!(clamp_code.result_slot.is_none());
    assert_eq!(
        clamp_code.ops.iter().filter(|op| matches!(op, OpCode::CheckRequire(_))).count(),
        1,
        "runtime require in clamp() must still be emitted"
    );

    let mixed_code = find_fn_code(&module.main_code, "mixed");
    let mixed_ensures = mixed_code
        .ops
        .iter()
        .filter(|op| matches!(op, OpCode::CheckEnsure(_)))
        .count();
    assert_eq!(mixed_ensures, 1, "only unproven ensure in mixed() should remain");

    let mut out = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.result_type_id = result_tid;
    let val = vm.run(&module).unwrap();
    assert_eq!(val, Value::Int(100));

    // Confirm the remaining runtime ensure in mixed() still catches violations (C002).
    let fail_src = r#"
fn mixed(x: Int) -> Int
  ensure result >= 0
  ensure result % 2 == 0
{
  if x < 0 { 0 } else { x }
}
mixed(3)
"#;
    let (fail_mod, _, result_tid2) = compile_checked(fail_src);
    let mut out2 = Vec::new();
    let mut vm2 = FlowVM::new(CapabilityPolicy::deny_all(), &mut out2);
    vm2.result_type_id = result_tid2;
    let err = vm2.run(&fail_mod).unwrap_err();
    assert_eq!(err.code, "C002");
}

#[test]
fn higher_order_fast_paths_work_for_closures_and_builtins() {
    let src = r#"
import "std/list"
import "std/math"
let nums = [1, 2, 3, 4, 5, 6]
let evens = nums |> filter(|x| => x % 2 == 0)
let doubled = evens |> map(|x| => x * 2)
let total = doubled |> reduce(0, |acc, x| => acc + x)
let has_big = doubled |> any(|x| => x > 10)
let all_pos = doubled |> all(|x| => x > 0)
let found = match doubled |> find(|x| => x == 8) {
  Ok(v) => v
  Err(_) => -1
}
let negs = [-3, -1, 2] |> map(abs_int)
let neg_sum = negs |> reduce(0, |a, b| => a + b)
total + found + neg_sum + (if has_big && all_pos { 1 } else { 0 })
"#;
    let (module, _, result_tid) = compile_checked(src);
    let mut out = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.result_type_id = result_tid;
    let val = vm.run(&module).unwrap();
    // evens=[2,4,6], doubled=[4,8,12], total=24, found=8, neg_sum=6, bool=1 => 39
    assert_eq!(val, Value::Int(39));
}

#[test]
fn proven_ensure_never_elides_when_require_fails_at_runtime() {
    let src = r#"
fn clamp(val: Int, lo: Int, hi: Int) -> Int
  require lo <= hi
  ensure result >= lo && result <= hi
{
  if val < lo { lo } else if val > hi { hi } else { val }
}
fn run_it(lo: Int, hi: Int) -> Int { clamp(5, lo, hi) }
run_it(10, 2)
"#;
    let (module, _, result_tid) = compile_checked(src);
    let mut out = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.result_type_id = result_tid;
    let err = vm.run(&module).unwrap_err();
    assert_eq!(err.code, "C001");
}
