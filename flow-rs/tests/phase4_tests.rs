//! Integration tests for Phase 4: Contract Prover 2.0, `std/ai`, WASM string ABI, and CLI `verify`/`fix`.

use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::loader::load_program;
use flow::vm::FlowVM;
use flow::capabilities::CapabilityPolicy;

fn check_proofs(src: &str) -> Vec<(String, String, &'static str)> {
    let prog = load_program(src, "<p4>").expect("load should succeed");
    let mut checker = TypeChecker::new();
    checker.check(&prog).expect("check should succeed");
    checker
        .contract_proofs
        .into_iter()
        .map(|p| (p.fn_name, p.kind, p.status))
        .collect()
}

fn run(src: &str) -> String {
    let prog = load_program(src, "<p4>").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let mut enum_names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    enum_names.sort();
    enum_names.dedup();
    let result_tid = enum_names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    let mut out = Vec::<u8>::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.result_type_id = result_tid;
    vm.run(&module).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn test_prover2_relational_clamp_proven() {
    let proofs = check_proofs(r#"
fn clamp(v: Int, lo: Int, hi: Int) -> Int
  require lo <= hi
  ensure result >= lo && result <= hi
{
  if v < lo { lo } else if v > hi { hi } else { v }
}
"#);
    assert!(
        proofs.iter().any(|(f, k, s)| f == "clamp" && k == "ensure" && *s == "proven"),
        "expected clamp ensure to be proven, got {:?}",
        proofs
    );
}

#[test]
fn test_prover2_len_and_match_range_proven() {
    let proofs = check_proofs(r#"
fn list_len_nonneg(xs: List<Int>) -> Int
  ensure result >= 0
{
  len(xs)
}

fn pick_bounded(flag: Bool) -> Int
  ensure result >= 5 && result <= 10
{
  match flag {
    true => 5
    false => 10
  }
}
"#);
    assert!(proofs.iter().any(|(f, k, s)| f == "list_len_nonneg" && k == "ensure" && *s == "proven"), "{:?}", proofs);
    assert!(proofs.iter().any(|(f, k, s)| f == "pick_bounded" && k == "ensure" && *s == "proven"), "{:?}", proofs);
}

#[test]
fn test_std_ai_cosine_similarity() {
    let out = run(r#"
import "std/ai"
print(str(cosine_similarity([1.0, 0.0], [1.0, 0.0])))
print(str(cosine_similarity([1.0, 0.0], [0.0, 1.0])))
print(str(cosine_similarity([1.0], [1.0, 2.0])))
"#);
    assert_eq!(out, "Ok(1.0)\nOk(0.0)\nErr(Vector length mismatch: 1 vs 2)\n");
}

#[cfg(feature = "wasm")]
#[test]
fn test_feature_wasm_call_str_echo() {
    // Minimal valid WASM module:
    // (memory (export "memory") 1)
    // (func (export "echo") (param i32 i32) (result i64)
    //   (i64.or (i64.shl (i64.extend_i32_u (local.get 0)) (i64.const 32))
    //           (i64.extend_i32_u (local.get 1))))
    let wasm_bytes: [u8; 61] = [
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
        0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7e, // type: (i32, i32) -> i64
        0x03, 0x02, 0x01, 0x00, // func section
        0x05, 0x03, 0x01, 0x00, 0x01, // memory: min 1 page
        0x07, 0x11, 0x02, // export section (2 exports)
            0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00,
            0x04, b'e', b'c', b'h', b'o', 0x00, 0x00,
        0x0a, 0x0e, 0x01, 0x0c, 0x00, // code section: 1 func, 12 bytes, 0 locals
            0x20, 0x00, 0xad, // local.get 0; i64.extend_i32_u
            0x42, 0x20, 0x86, // i64.const 32; i64.shl
            0x20, 0x01, 0xad, // local.get 1; i64.extend_i32_u
            0x84, 0x0b, // i64.or; end
    ];
    let dir = std::env::temp_dir().join("flow_wasm_str_test");
    let _ = std::fs::create_dir_all(&dir);
    let file = dir.join("echo.wasm");
    std::fs::write(&file, &wasm_bytes).unwrap();
    let file_str = file.to_string_lossy().replace('\\', "/");
    let dir_str = dir.to_string_lossy().to_string();

    let src = format!(
        "import \"std/wasm\"\nprint(str(wasm_call_str(\"{}\", \"echo\", \"hello wasm!\")))",
        file_str
    );
    let prog = load_program(&src, "<wasm-str>").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let mut enum_names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    enum_names.sort();
    enum_names.dedup();
    let result_tid = enum_names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    let mut out = Vec::<u8>::new();
    let policy = CapabilityPolicy::deny_all().with_wasm_dirs(vec![dir_str]);
    let mut vm = FlowVM::new(policy, &mut out);
    vm.result_type_id = result_tid;
    vm.run(&module).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(String::from_utf8(out).unwrap(), "Ok(hello wasm!)\n");
}
