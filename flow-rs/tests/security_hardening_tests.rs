//! Security & reliability regression tests:
//! - Checked i64 arithmetic in FlowVM (R001 instead of debug panic / release wrap)
//! - SSRF private/loopback/metadata IP blocking under wildcard allow_net

use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::loader::load_program;
use flow::vm::FlowVM;

fn run_expect_err(src: &str) -> flow::error::FlowError {
    let prog = load_program(src, "<test>").unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
        .with_proofs(&checker.contract_proofs)
        .compile(&prog);
    let mut out = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.run(&module).unwrap_err()
}

#[test]
fn test_vm_checked_i64_arithmetic_returns_r001() {
    let cases = [
        ("fn id(n: Int) -> Int { n }\nid(9223372036854775807) + 1\n", "overflow"),
        ("fn id(n: Int) -> Int { n }\nid(-9223372036854775807 - 1) - 1\n", "overflow"),
        ("fn id(n: Int) -> Int { n }\nid(9223372036854775807) * 2\n", "overflow"),
        ("fn id(n: Int) -> Int { n }\nlet m = id(-9223372036854775807 - 1)\nm / id(-1)\n", "overflow"),
        ("fn id(n: Int) -> Int { n }\nlet m = id(-9223372036854775807 - 1)\nm % id(-1)\n", "overflow"),
        ("fn id(n: Int) -> Int { n }\nlet m = id(-9223372036854775807 - 1)\n-m\n", "overflow"),
    ];
    for (src, needle) in cases {
        let err = run_expect_err(src);
        assert_eq!(err.code, "R001", "expected R001 for:\n{}", src);
        assert!(err.message.contains(needle), "unexpected message: {}", err.message);
    }
}

#[test]
fn test_check_net_blocks_private_and_metadata_under_wildcard() {
    let wildcard = CapabilityPolicy::allow_all();
    let blocked = [
        "http://127.0.0.1:8080/admin",
        "http://localhost/secret",
        "http://sub.localhost/secret",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://172.16.0.1/internal",
        "http://192.168.1.1/router",
        "http://0.0.0.0:9000/",
        "http://[::1]:8080/",
        "http://[::ffff:169.254.169.254]/meta",
        "http://[fe80::1]/ll",
        "http://[fc00::1]/ula",
    ];
    for url in blocked {
        let res = wildcard.check_net(url);
        assert!(res.is_some(), "expected SSRF block for {}", url);
    }
    assert!(wildcard.check_net("https://api.example.com/v1").is_none());

    // Explicit exact host grants remain allowed for deliberate local dev/testing.
    let explicit = CapabilityPolicy::with_dirs(
        false,
        false,
        true,
        false,
        false,
        Vec::new(),
        Vec::new(),
        vec!["127.0.0.1".to_string()],
        Vec::new(),
        Vec::new(),
    );
    assert!(explicit.check_net("http://127.0.0.1:8080/ok").is_none());
    assert!(explicit.check_net("http://169.254.169.254/blocked").is_some());
}
