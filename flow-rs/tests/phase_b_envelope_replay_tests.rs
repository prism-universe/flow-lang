//! Integration tests for Phase B: Resource Envelope (`R008`/`R009`) & Deterministic Replay (`R010`).

use std::fs;
use std::process::Command;

use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::loader::load_program;
use flow::trace::{TraceRecorder, TraceReplayer};
use flow::vm::FlowVM;

fn compile_and_vm<'a>(
    src: &str,
    policy: CapabilityPolicy,
    out: &'a mut Vec<u8>,
) -> (flow::compiler::CompiledModule, FlowVM<'a>) {
    let prog = load_program(src, "<phase_b>").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let mut enum_names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    enum_names.sort();
    enum_names.dedup();
    let result_tid = enum_names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let rec_fields = checker.record_fields.clone();
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
        .with_proofs(&checker.contract_proofs)
        .compile(&prog);
    let mut vm = FlowVM::new(policy, out);
    vm.result_type_id = result_tid;
    vm.record_fields = rec_fields;
    (module, vm)
}

#[test]
fn test_max_alloc_bytes_stops_string_doubling_bomb() {
    let src = r#"
fn pow2(s: String, k: Int) -> String {
  if k <= 0 { s } else { pow2(s + s, k - 1) }
}
print(str(len_str(pow2("abcdefgh", 18))))
"#;
    let mut out = Vec::new();
    let (module, mut vm) = compile_and_vm(src, CapabilityPolicy::deny_all(), &mut out);
    vm.set_max_alloc_bytes(512 * 1024); // 512 KB cap
    let err = vm.run(&module).unwrap_err();
    assert_eq!(err.code, "R008", "expected R008, got {:?}", err);
}

#[test]
fn test_max_alloc_bytes_stops_range_allocation() {
    let src = "print(str(len(range(0, 50000))))\n";
    let mut out = Vec::new();
    let (module, mut vm) = compile_and_vm(src, CapabilityPolicy::deny_all(), &mut out);
    vm.set_max_alloc_bytes(64 * 1024);
    let err = vm.run(&module).unwrap_err();
    assert_eq!(err.code, "R008", "expected R008, got {:?}", err);
}

#[test]
fn test_wall_clock_timeout_stops_infinite_tail_loop() {
    let src = "fn spin(n: Int) -> Int { spin(n + 1) }\nprint(spin(0))\n";
    let mut out = Vec::new();
    let (module, mut vm) = compile_and_vm(src, CapabilityPolicy::deny_all(), &mut out);
    vm.set_timeout_ms(40);
    let err = vm.run(&module).unwrap_err();
    assert_eq!(err.code, "R009", "expected R009, got {:?}", err);
}

#[test]
fn test_deterministic_record_and_offline_replay_deny_all() {
    let tmp = std::env::temp_dir().join("flow_phase_b_trace");
    let _ = fs::create_dir_all(&tmp);
    let data_file = tmp.join("note.txt");
    fs::write(&data_file, "hello-trace").unwrap();
    let dp = data_file.to_string_lossy().replace('\\', "/");

    std::env::set_var("FLOW_PHASE_B_ENV", "original-value");
    let src = format!(
        r#"
import "std/time"
import "std/uuid"
import "std/env"
import "std/fs"
let ts = unix_time_ms()
let id = uuid_v4()
let ev = env_get("FLOW_PHASE_B_ENV")
let body = read_file("{dp}")
print(str(ts) + "|" + str(id) + "|" + str(ev) + "|" + str(body))
"#,
    );

    let policy = CapabilityPolicy::with_dirs(
        true,
        false,
        false,
        true,
        false,
        vec![tmp.to_string_lossy().to_string()],
        vec![],
        vec![],
        vec!["FLOW_PHASE_B_ENV".to_string()],
        vec![],
    );

    let mut rec_out = Vec::new();
    let (module1, mut vm1) = compile_and_vm(&src, policy, &mut rec_out);
    vm1.recorder = Some(TraceRecorder::new());
    vm1.run(&module1).unwrap();
    let trace_json = vm1.recorder.as_ref().unwrap().to_json().unwrap();
    let recorded_stdout = String::from_utf8(rec_out).unwrap();

    // Mutate environment and DELETE the source file — replay must still match bit-for-bit under deny_all()!
    std::env::set_var("FLOW_PHASE_B_ENV", "mutated-value");
    let _ = fs::remove_file(&data_file);

    let mut rep_out = Vec::new();
    let (module2, mut vm2) = compile_and_vm(&src, CapabilityPolicy::deny_all(), &mut rep_out);
    vm2.replayer = Some(TraceReplayer::from_json(&trace_json).unwrap());
    vm2.run(&module2).unwrap();
    assert_eq!(vm2.replayer.as_ref().unwrap().remaining(), 0);
    drop(vm2);
    let replayed_stdout = String::from_utf8(rep_out).unwrap();
    assert_eq!(replayed_stdout, recorded_stdout);

    // Changing requested env key MUST fail fast with R010!
    let drifted = src.replace("FLOW_PHASE_B_ENV", "OTHER_ENV_KEY");
    let mut bad_out = Vec::new();
    let (module3, mut vm3) = compile_and_vm(&drifted, CapabilityPolicy::deny_all(), &mut bad_out);
    vm3.replayer = Some(TraceReplayer::from_json(&trace_json).unwrap());
    let err = vm3.run(&module3).unwrap_err();
    assert_eq!(err.code, "R010", "expected R010 on replay drift, got {:?}", err);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_cli_record_and_replay_flags() {
    let tmp = std::env::temp_dir().join("flow_phase_b_cli");
    let _ = fs::create_dir_all(&tmp);
    let script = tmp.join("app.fl");
    let trace = tmp.join("trace.json");
    fs::write(
        &script,
        r#"
import "std/time"
import "std/env"
print(str(unix_time_ms()) + ":" + str(env_get("FLOW_CLI_TRACE_KEY")))
"#,
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_flow");

    let r_rec = Command::new(bin)
        .env("FLOW_CLI_TRACE_KEY", "recorded-ok")
        .args([
            "run",
            script.to_str().unwrap(),
            "--allow-env=FLOW_CLI_TRACE_KEY",
            &format!("--record={}", trace.to_str().unwrap()),
        ])
        .output()
        .unwrap();
    assert!(r_rec.status.success(), "{}", String::from_utf8_lossy(&r_rec.stderr));
    let out1 = String::from_utf8_lossy(&r_rec.stdout).to_string();

    // Replay with ZERO --allow-* flags and a DIFFERENT env value!
    let r_rep = Command::new(bin)
        .env("FLOW_CLI_TRACE_KEY", "should-not-be-read")
        .args([
            "run",
            script.to_str().unwrap(),
            &format!("--replay={}", trace.to_str().unwrap()),
        ])
        .output()
        .unwrap();
    assert!(r_rep.status.success(), "{}", String::from_utf8_lossy(&r_rep.stderr));
    let out2 = String::from_utf8_lossy(&r_rep.stdout).to_string();
    assert_eq!(out1, out2);

    let _ = fs::remove_dir_all(&tmp);
}
