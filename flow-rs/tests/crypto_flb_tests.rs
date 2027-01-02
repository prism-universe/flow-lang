//! Ed25519 signed `.flb` bundle tests (`--features crypto`).

#![cfg(feature = "crypto")]

use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::flb::{decode_flb, ed25519_keygen, encode_flb, sign_flb_bytes, verify_flb_signature};
use flow::loader::load_program;
use flow::vm::FlowVM;

#[test]
fn test_ed25519_sign_verify_and_tamper_rejection() {
    let (priv_hex, pub_hex) = ed25519_keygen().expect("keygen");
    let (_, other_pub_hex) = ed25519_keygen().expect("other keygen");

    let prog = load_program("print(40 + 2)", "signed.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    let core = encode_flb(&module, "{\"ok\":true}", 0).unwrap();

    // Unsigned bundle rejected by signature verification.
    assert!(verify_flb_signature(&core, Some(&pub_hex)).unwrap_err().contains("unsigned"));

    // Sign bundle -> decode succeeds -> verify succeeds -> executes identically!
    let signed = sign_flb_bytes(&core, &priv_hex).unwrap();
    let bundle = decode_flb(&signed).unwrap();
    let sig_info = bundle.signature.as_ref().expect("expected FSIG info");
    assert_eq!(sig_info.algorithm, "ed25519");
    assert_eq!(sig_info.pubkey_hex, pub_hex);

    let verified = verify_flb_signature(&signed, Some(&pub_hex)).unwrap();
    assert_eq!(verified.pubkey_hex, pub_hex);

    let mut out = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.run(&bundle.module).unwrap();
    assert_eq!(String::from_utf8(out).unwrap().trim(), "42");

    // Wrong public key rejected.
    let mismatch = verify_flb_signature(&signed, Some(&other_pub_hex)).unwrap_err();
    assert!(mismatch.contains("mismatch"), "got: {}", mismatch);

    // Flipping a byte inside FLB2 core invalidates signature!
    let mut tampered = signed.clone();
    tampered[20] ^= 0x01;
    assert!(verify_flb_signature(&tampered, Some(&pub_hex)).is_err());

    // Double-signing must be refused!
    assert!(sign_flb_bytes(&signed, &priv_hex).unwrap_err().contains("already signed"));

    // CLI end-to-end: `flow run --pubkey=`, `flow verify` auto-verifies FSIG, rejects unreadable pubkey file.
    let dir = std::env::temp_dir().join("flow_crypto_cli_test");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let flb_path = dir.join("signed.flb");
    let pub_path = dir.join("signer.pub");
    std::fs::write(&flb_path, &signed).unwrap();
    std::fs::write(&pub_path, format!("{}\n", pub_hex)).unwrap();
    let bin = env!("CARGO_BIN_EXE_flow");

    let run_ok = std::process::Command::new(bin)
        .args(["run", flb_path.to_str().unwrap(), &format!("--pubkey={}", pub_path.to_str().unwrap())])
        .output()
        .unwrap();
    assert_eq!(run_ok.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&run_ok.stderr));
    assert_eq!(String::from_utf8_lossy(&run_ok.stdout).trim(), "42");

    let run_bad_file = std::process::Command::new(bin)
        .args(["run", flb_path.to_str().unwrap(), "--pubkey=./does_not_exist.pub"])
        .output()
        .unwrap();
    assert_eq!(run_bad_file.status.code(), Some(2));

    let ver_auto = std::process::Command::new(bin)
        .args(["verify", flb_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(ver_auto.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ver_auto.stdout).contains("\"signature_verified\":true"));

    // Corrupt last byte of FSIG trailer -> `flow verify` auto-catches it with exit 4!
    let mut bad_sig = signed.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0xff;
    let bad_path = dir.join("bad_sig.flb");
    std::fs::write(&bad_path, &bad_sig).unwrap();
    let ver_bad = std::process::Command::new(bin)
        .args(["verify", bad_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(ver_bad.status.code(), Some(4));

    // `--strict-policy` on .flb reads embedded receipt `policy_ok: false`.
    let deny_core = encode_flb(&module, "{\"ok\":true,\"policy_ok\":false}", 0).unwrap();
    let deny_path = dir.join("deny.flb");
    std::fs::write(&deny_path, &deny_core).unwrap();
    let ver_strict = std::process::Command::new(bin)
        .args(["verify", deny_path.to_str().unwrap(), "--strict-policy"])
        .output()
        .unwrap();
    assert_eq!(ver_strict.status.code(), Some(4));
}
