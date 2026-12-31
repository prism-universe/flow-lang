//! Integration tests for Phase D: Proof-Carrying Bytecode (`.flb`) & strict `verify_bytecode()`.

use std::fs;
use std::process::Command;

use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::flb::{decode_flb, encode_flb, verify_bytecode};
use flow::loader::load_program;
use flow::vm::FlowVM;

#[test]
fn test_flb_roundtrip_execution_and_tamper_rejection() {
    let src = r#"
fn clamp(v: Int, lo: Int, hi: Int) -> Int
  require lo <= hi
  ensure result >= lo && result <= hi
{
  if v < lo { lo } else if v > hi { hi } else { v }
}
print(str(clamp(150, 0, 100)) + "," + str(clamp(-5, 0, 100)))
"#;
    let prog = load_program(src, "clamp.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
        .with_proofs(&checker.contract_proofs)
        .compile(&prog);

    let receipt_json = r#"{"receipt_version":1,"source_sha256":"abc"}"#;
    let mut bytes = encode_flb(&module, receipt_json, 0).unwrap();
    let decoded = decode_flb(&bytes).unwrap();
    assert_eq!(decoded.receipt_json, receipt_json);

    let mut out = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.run(&decoded.module).unwrap();
    assert_eq!(String::from_utf8(out).unwrap().trim(), "100,0");

    // Flip 1 byte inside payload -> SHA-256 integrity check MUST reject!
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    let err = decode_flb(&bytes).unwrap_err();
    assert!(err.contains("integrity check failed"), "got: {}", err);
}

#[test]
fn test_bytecode_verifier_rejects_bad_jump_and_local_slot() {
    let prog = load_program("let x = 1\nprint(x)\n", "ok.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let mut module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    assert!(verify_bytecode(&module).is_ok());

    // Corrupt jump target out of bounds
    let mut bad_code = (*module.main_code).clone();
    bad_code.ops[0] = flow::bytecode::OpCode::Jump(99999);
    module.main_code = std::rc::Rc::new(bad_code);
    assert!(verify_bytecode(&module).is_err());

    // Corrupt local slot out of bounds
    let mut bad_local = (*module.main_code).clone();
    bad_local.ops[0] = flow::bytecode::OpCode::LoadLocal(999);
    module.main_code = std::rc::Rc::new(bad_local);
    assert!(verify_bytecode(&module).is_err());
}

#[test]
fn test_cli_build_verify_and_run_flb() {
    let tmp = std::env::temp_dir().join("flow_phase_d_cli");
    let _ = fs::create_dir_all(&tmp);
    let src_path = tmp.join("app.fl");
    let flb_path = tmp.join("app.flb");
    fs::write(
        &src_path,
        r#"
fn double(n: Int) -> Int
  ensure result == n * 2
{
  n * 2
}
print(str(double(21)))
"#,
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_flow");

    let rb = Command::new(bin)
        .args(["build", src_path.to_str().unwrap(), &format!("--out={}", flb_path.to_str().unwrap())])
        .output()
        .unwrap();
    assert!(rb.status.success(), "{}", String::from_utf8_lossy(&rb.stderr));
    assert!(flb_path.exists());

    // Verify embedded receipt directly from .flb
    let rv = Command::new(bin)
        .args(["verify", flb_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(rv.status.success(), "{}", String::from_utf8_lossy(&rv.stderr));
    let receipt = String::from_utf8_lossy(&rv.stdout);
    assert!(receipt.contains("\"receipt_version\":1"), "{}", receipt);
    assert!(receipt.contains("\"function_effects\":"), "{}", receipt);

    // Delete source file — .flb still runs independently!
    let _ = fs::remove_file(&src_path);
    let rr = Command::new(bin)
        .args(["run", flb_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(rr.status.success(), "{}", String::from_utf8_lossy(&rr.stderr));
    assert_eq!(String::from_utf8_lossy(&rr.stdout).trim(), "42");

    let _ = fs::remove_dir_all(&tmp);
}
