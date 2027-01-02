//! Phase 1 "Git-Level Trust" tests:
//! - Comment-preserving `flow fmt` (zero silent comment loss)
//! - Exact binary-search shrinking in `fuzzer.rs` (i64::MAX / 2 + 1)
//! - Differential prover soundness fuzzer (nothing `proven` ever fails C002 at runtime)
//! - `flow gate` advisory formatting vs `--strict-fmt` hard failure
//! - Overflow-aware static warnings on unguarded `i64` ops in `ensure` functions
//! - Trace coverage CI gate across all non-deterministic read builtins
//! - `VirtualEnv` `list_dir` / `mkdir_all` isolation

use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::Command;

use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::contracts::collect_overflow_warnings;
use flow::fmt::{extract_comments, format_source_preserving_comments};
use flow::loader::load_program;
use flow::vm::{FlowVM, Value, VirtualEnv};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_flow")
}

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("flow_p1_trust_{}", name));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn test_fmt_preserves_header_and_inline_comments() {
    // 1. Header comment + messy body -> header preserved AND body canonically formatted.
    let src_hdr = "// Header comment\n// Second line\nfn   add(a:Int,b:Int)->Int{a+b}\n";
    let prog = load_program(src_hdr, "hdr.fl").unwrap();
    let out = format_source_preserving_comments(src_hdr, &prog).unwrap();
    assert!(out.contains("// Header comment"), "got: {}", out);
    assert!(out.contains("// Second line"), "got: {}", out);
    assert!(out.contains("fn add(a: Int, b: Int) -> Int"), "got: {}", out);
    assert_eq!(extract_comments(&out), extract_comments(src_hdr));

    // 2. Inline comment + block comment + string containing // -> zero comments dropped.
    let src_inline = "fn f(x: Int) -> Int {\n  let u = \"https://example.com\" // trailing note\n  /* block */\n  x + 1   \n}\n";
    let prog2 = load_program(src_inline, "in.fl").unwrap();
    let out2 = format_source_preserving_comments(src_inline, &prog2).unwrap();
    assert_eq!(extract_comments(&out2), vec!["// trailing note", "/* block */"]);
    assert!(out2.contains("\"https://example.com\""));
    assert!(!out2.contains("   \n"));

    // 3. CLI `flow fmt --write` keeps comments on disk.
    let dir = temp_dir("fmt_comments");
    let f = dir.join("c.fl");
    fs::write(&f, src_inline).unwrap();
    let st = Command::new(bin()).args(["fmt", f.to_str().unwrap(), "--write"]).status().unwrap();
    assert_eq!(st.code(), Some(0));
    let after = fs::read_to_string(&f).unwrap();
    assert!(after.contains("// trailing note") && after.contains("/* block */"), "got: {}", after);
}

#[test]
fn test_fuzzer_binary_search_shrinks_double_to_exact_boundary() {
    let dir = temp_dir("bin_shrink");
    let f = dir.join("dbl.fl");
    fs::write(
        &f,
        "fn double(n: Int) -> Int\n  require n >= 0\n  ensure result >= 0\n{\n  n * 2\n}\n",
    )
    .unwrap();

    let out = Command::new(bin())
        .args(["test", f.to_str().unwrap(), "--fuzz", "--fuzz-iters=50", "--seed=1"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Exact minimal integer where `n * 2` overflows i64: i64::MAX / 2 + 1 = 4611686018427387904.
    assert!(
        stdout.contains("double(4611686018427387904)"),
        "expected exact binary-shrunk boundary 4611686018427387904, got:\n{}",
        stdout
    );
}

#[test]
fn test_differential_prover_soundness_fuzzer() {
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut z = self.0;
            self.0 = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn pick(&mut self, n: usize) -> usize {
            (self.next() as usize) % n
        }
        fn range(&mut self, lo: i64, hi: i64) -> i64 {
            let span = (hi as i128 - lo as i128 + 1) as u128;
            (lo as i128 + (self.next() as u128 % span) as i128) as i64
        }
    }

    let mut rng = Rng(0x5eed_cafe_1234_5678);
    let mut proven_total = 0usize;
    let ops = ["+", "-", "*"];
    let ensures = [
        "result >= 0",
        "result >= lo",
        "result <= hi",
        "result >= lo && result <= hi",
        "result > 0",
    ];
    let requires = [
        "lo <= hi",
        "x >= 0 && lo <= hi",
        "x >= 0 && x <= 100 && lo <= hi",
        "x > 0 && lo >= 0 && lo <= hi",
        "x >= -50 && x <= 50 && lo <= hi",
    ];

    for i in 0..250 {
        let req = requires[rng.pick(requires.len())];
        let ens = ensures[rng.pick(ensures.len())];
        let op = ops[rng.pick(ops.len())];
        let c = rng.range(-10, 10);
        let shadow = rng.pick(3) == 0;
        let body = if rng.pick(2) == 0 {
            format!(
                "if x < lo {{ lo }} else if x > hi {{ hi }} else {{ {} }}",
                if shadow {
                    format!("let lo = {}; x {} 1", c, op)
                } else {
                    format!("x {} {}", op, c)
                }
            )
        } else if shadow {
            format!("let x = x {} {};\n  if x < 0 {{ 0 }} else {{ x }}", op, c)
        } else {
            format!("if x < 0 {{ 0 }} else {{ x {} {} }}", op, c)
        };
        let src = format!(
            "fn target(x: Int, lo: Int, hi: Int) -> Int\n  require {}\n  ensure {}\n{{\n  {}\n}}\n",
            req, ens, body.replace(';', "\n ")
        );
        let Ok(prog) = load_program(&src, &format!("gen_{}.fl", i)) else {
            continue;
        };
        let mut checker = TypeChecker::new();
        if checker.check(&prog).is_err() {
            continue;
        }
        let proven_ensure = checker
            .contract_proofs
            .iter()
            .any(|p| p.fn_name == "target" && p.kind == "ensure" && p.status == "proven");
        if !proven_ensure {
            continue;
        }
        proven_total += 1;

        // Compile WITH proof elision off so the runtime VM STILL executes `ensure` to catch any false proof!
        let module = BytecodeCompiler::new(checker.variant_infos.clone(), checker.record_fields.clone()).compile(&prog);
        let slot = module.global_names.iter().position(|n| n == "target").unwrap();
        let span = flow::error::SourceSpan { file: "diff".to_string(), line: 1, col: 1, end_line: 1, end_col: 1 };

        let samples: &[i64] = &[0, 1, -1, 50, -50, 100, -100, 1000, i64::MAX, i64::MIN];
        for _ in 0..16 {
            let args = vec![
                Value::Int(samples[rng.pick(samples.len())]),
                Value::Int(samples[rng.pick(samples.len())]),
                Value::Int(samples[rng.pick(samples.len())]),
            ];
            let mut sink = io::sink();
            let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut sink);
            vm.set_max_steps(20_000);
            if vm.run(&module).is_err() {
                continue;
            }
            let callee = vm.get_global(slot).cloned().unwrap();
            if let Err(err) = vm.call_value(callee, args.clone(), &span) {
                assert_ne!(
                    err.code, "C002",
                    "SOUNDNESS BUG! Prover marked ensure as 'proven' but runtime C002 fired!\nsrc:\n{}\nargs: {:?}\nerr: {}",
                    src, args, err
                );
            }
        }
    }
    assert!(proven_total > 0, "expected prover to prove at least several generated functions");
}

#[test]
fn test_gate_advisory_fmt_vs_strict_fmt() {
    let dir = temp_dir("gate_adv");
    let f = dir.join("ugly.fl");
    fs::write(&f, "fn   add1(n:Int)->Int{n+1}\ntest \"ok\" { assert(add1(1) == 2, \"ok\") }\n").unwrap();

    // Default gate: fmt diff is ADVISORY -> exit 0, ok: true, fmt_ok: false, fmt_advisory: true.
    let adv = Command::new(bin())
        .args(["gate", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    let aj = String::from_utf8_lossy(&adv.stdout);
    assert_eq!(adv.status.code(), Some(0), "expected advisory exit 0, got: {}", aj);
    assert!(aj.contains("\"ok\":true"), "got: {}", aj);
    assert!(aj.contains("\"fmt_ok\":false"), "got: {}", aj);
    assert!(aj.contains("\"fmt_advisory\":true"), "got: {}", aj);
    assert!(aj.contains("\"advisory_warnings\":["), "got: {}", aj);

    // --strict-fmt turns fmt diff into hard exit 3!
    let strict = Command::new(bin())
        .args(["gate", dir.to_str().unwrap(), "--strict-fmt", "--json"])
        .output()
        .unwrap();
    let sj = String::from_utf8_lossy(&strict.stdout);
    assert_eq!(strict.status.code(), Some(3), "expected strict exit 3, got: {}", sj);
    assert!(sj.contains("\"ok\":false"), "got: {}", sj);
}

#[test]
fn test_overflow_aware_static_warnings() {
    let unguarded = "fn dbl(n: Int) -> Int\n  ensure result >= 0\n{\n  n * 2\n}\n";
    let p1 = load_program(unguarded, "u.fl").unwrap();
    let w1 = collect_overflow_warnings(&p1);
    assert!(!w1.is_empty(), "expected overflow warning for unguarded n * 2");

    let guarded = "fn dbl_safe(n: Int) -> Int\n  require n >= 0 && n <= 1000\n  ensure result >= 0\n{\n  n * 2\n}\n";
    let p2 = load_program(guarded, "g.fl").unwrap();
    let w2 = collect_overflow_warnings(&p2);
    assert!(w2.is_empty(), "expected zero warnings for bounded n * 2, got: {:?}", w2);

    // Also surfaced inside `flow verify --json`.
    let dir = temp_dir("ovf_warn");
    let f = dir.join("u.fl");
    fs::write(&f, unguarded).unwrap();
    let v = Command::new(bin()).args(["verify", f.to_str().unwrap(), "--json"]).output().unwrap();
    assert_eq!(v.status.code(), Some(0));
    let vj = String::from_utf8_lossy(&v.stdout);
    assert!(vj.contains("\"warnings\":[{"), "expected warnings array in {}", vj);
}

#[test]
fn test_trace_coverage_ci_gate_for_nondet_builtins() {
    let src = fs::read_to_string("src/stdlib.rs").expect("read src/stdlib.rs");
    let required = [
        "read_file",
        "exists",
        "list_dir",
        "unix_time_ms",
        "uuid_v4",
        "uuid_v7",
        "env_get",
        "http_get",
        "http_post",
        "http_request",
        "http_get_headers",
        "http_post_json",
        "http_fetch",
    ];
    for name in required {
        let helper = format!("fn std_{}_impl(", name);
        let needle = format!("\"{}\" => {{", name);
        let slice = if let Some(start) = src.find(&helper) {
            let rest = &src[start + helper.len()..];
            let end_rel = rest
                .find("\n#[inline(never)]")
                .or_else(|| rest.find("\nfn "))
                .unwrap_or(rest.len());
            &rest[..end_rel]
        } else {
            let start = src
                .find(&needle)
                .unwrap_or_else(|| panic!("missing builtin match arm '{}' in stdlib.rs", name));
            let rest = &src[start..];
            let end_rel = rest[needle.len()..]
                .find("\n        \"")
                .map(|i| i + needle.len())
                .unwrap_or(rest.len().min(2000));
            &rest[..end_rel]
        };
        assert!(
            slice.contains("vm.replayer"),
            "non-deterministic builtin '{}' is missing vm.replayer hook!",
            name
        );
        assert!(
            slice.contains("vm.recorder"),
            "non-deterministic builtin '{}' is missing vm.recorder hook!",
            name
        );
    }
}

#[test]
fn test_virtual_env_list_dir_and_mkdir_all() {
    let src = r#"
import "std/fs"
import "std/test"
let _ = mkdir_all("virtual/dir")
let _ = write_file("virtual/dir/a.txt", "1")
let _ = write_file("virtual/dir/b.txt", "2")
match list_dir("virtual/dir") {
  Ok(items) => assert_eq(len(items), 2, "two virtual entries")
  Err(e) => assert(false, e)
}
"#;
    let prog = load_program(src, "venv_dir.fl").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let mut names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    names.sort();
    names.dedup();
    let tid = names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    let mut sink = io::sink();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut sink);
    vm.result_type_id = tid;
    vm.virtual_env = Some(VirtualEnv::default());
    vm.run(&module).unwrap();
}
