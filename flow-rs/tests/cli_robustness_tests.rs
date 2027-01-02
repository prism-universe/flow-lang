//! Integration tests for CLI modularity, exit codes (0-5), onboarding commands,
//! templates, gate, directory test discovery + --changed caching, doctor, and completions.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_flow")
}

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("flow_cli_rob_{}", name));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn test_help_and_did_you_mean_suggestions() {
    let top = Command::new(bin()).arg("--help").output().unwrap();
    assert_eq!(top.status.code(), Some(0));
    let out = String::from_utf8_lossy(&top.stdout);
    for cmd in ["guide", "explain", "doc", "gate", "watch", "doctor", "completions", "build", "bind", "update"] {
        assert!(out.contains(cmd), "top help missing '{}'", cmd);
    }

    let sub = Command::new(bin()).args(["run", "--help"]).output().unwrap();
    assert_eq!(sub.status.code(), Some(0));
    let sout = String::from_utf8_lossy(&sub.stdout);
    assert!(sout.contains("--strict-policy"));
    assert!(sout.contains("--replay=<val>"));

    let bad_cmd = Command::new(bin()).arg("verif").output().unwrap();
    assert_eq!(bad_cmd.status.code(), Some(2));
    let berr = String::from_utf8_lossy(&bad_cmd.stderr);
    assert!(berr.contains("Did you mean 'verify'"), "got: {}", berr);

    let bad_flag = Command::new(bin()).args(["run", "x.fl", "--strct-policy"]).output().unwrap();
    assert_eq!(bad_flag.status.code(), Some(2));
    let ferr = String::from_utf8_lossy(&bad_flag.stderr);
    assert!(ferr.contains("Did you mean '--strict-policy'"), "got: {}", ferr);
}

#[test]
fn test_standardized_exit_codes_0_to_5() {
    let dir = temp_dir("exit_codes");

    // 0: success
    let ok_f = dir.join("ok.fl");
    fs::write(&ok_f, "print(\"ok\")\n").unwrap();
    assert_eq!(Command::new(bin()).args(["run", ok_f.to_str().unwrap()]).status().unwrap().code(), Some(0));

    // 1: runtime error (division by zero)
    let rt_f = dir.join("rt.fl");
    fs::write(&rt_f, "fn boom(a: Int, b: Int) -> Int { a / b }\nprint(boom(1, 0))\n").unwrap();
    assert_eq!(Command::new(bin()).args(["run", rt_f.to_str().unwrap()]).status().unwrap().code(), Some(1));

    // 2: missing file
    assert_eq!(Command::new(bin()).args(["run", dir.join("nope.fl").to_str().unwrap()]).status().unwrap().code(), Some(2));

    // 3: static type error
    let ty_f = dir.join("ty.fl");
    fs::write(&ty_f, "let x: Int = \"wrong\"\n").unwrap();
    assert_eq!(Command::new(bin()).args(["check", ty_f.to_str().unwrap()]).status().unwrap().code(), Some(3));

    // 3: static contract violation (C001)
    let sc_f = dir.join("sc.fl");
    fs::write(&sc_f, "fn pos(n: Int) -> Int require n > 0 { n }\nprint(pos(0))\n").unwrap();
    assert_eq!(Command::new(bin()).args(["check", sc_f.to_str().unwrap()]).status().unwrap().code(), Some(3));

    // 4: --strict-policy refusal
    let pol_f = dir.join("pol.fl");
    fs::write(&pol_f, "import \"std/env\"\nprint(env_get(\"SECRET\"))\n").unwrap();
    assert_eq!(
        Command::new(bin()).args(["verify", pol_f.to_str().unwrap(), "--strict-policy"]).status().unwrap().code(),
        Some(4)
    );

    // 4: tampered .flb integrity refusal
    let flb_f = dir.join("ok.flb");
    assert_eq!(
        Command::new(bin()).args(["build", ok_f.to_str().unwrap(), &format!("--out={}", flb_f.display())]).status().unwrap().code(),
        Some(0)
    );
    let mut bytes = fs::read(&flb_f).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    fs::write(&flb_f, bytes).unwrap();
    assert_eq!(Command::new(bin()).args(["verify", flb_f.to_str().unwrap()]).status().unwrap().code(), Some(4));

    // 5: replay trace mismatch (R010)
    let trace_f = dir.join("empty_trace.json");
    fs::write(&trace_f, "{\"version\":1,\"events\":[]}").unwrap();
    let rep_f = dir.join("rep.fl");
    fs::write(&rep_f, "import \"std/time\"\nprint(unix_time_ms())\n").unwrap();
    assert_eq!(
        Command::new(bin())
            .args(["run", rep_f.to_str().unwrap(), &format!("--replay={}", trace_f.display())])
            .status()
            .unwrap()
            .code(),
        Some(5)
    );
}

#[test]
fn test_guide_explain_and_doc_commands() {
    let g_ai = Command::new(bin()).args(["guide", "--ai"]).output().unwrap();
    assert_eq!(g_ai.status.code(), Some(0));
    let gout = String::from_utf8_lossy(&g_ai.stdout);
    assert!(gout.contains("Real Gotchas"));
    assert!(gout.contains("T006"));
    assert!(gout.contains("flow gate"));

    let g_compact = Command::new(bin()).args(["guide", "--compact"]).output().unwrap();
    assert_eq!(g_compact.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&g_compact.stdout).contains("Quick Sheet"));

    let g_json = Command::new(bin()).args(["guide", "--json"]).output().unwrap();
    assert_eq!(g_json.status.code(), Some(0));
    let gj = String::from_utf8_lossy(&g_json.stdout);
    assert!(gj.contains("\"ok\":true"));
    assert!(gj.contains("\"available_modules\""));
    assert!(gj.contains("\"disabled_modules\""));

    let ex = Command::new(bin()).args(["explain", "c001"]).output().unwrap();
    assert_eq!(ex.status.code(), Some(0));
    let eout = String::from_utf8_lossy(&ex.stdout);
    assert!(eout.contains("C001"));
    assert!(eout.contains("Precondition failed"));

    let ex_bad = Command::new(bin()).args(["explain", "Z999"]).output().unwrap();
    assert_eq!(ex_bad.status.code(), Some(2));

    let doc_list = Command::new(bin()).arg("doc").output().unwrap();
    assert_eq!(doc_list.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&doc_list.stdout).contains("std/map"));

    let doc_mod = Command::new(bin()).args(["doc", "map"]).output().unwrap();
    assert_eq!(doc_mod.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&doc_mod.stdout).contains("map_get"));

    let doc_bi = Command::new(bin()).args(["doc", "clamp_int", "--json"]).output().unwrap();
    assert_eq!(doc_bi.status.code(), Some(0));
    let bj = String::from_utf8_lossy(&doc_bi.stdout);
    assert!(bj.contains("\"module\":\"std/math\""));
    assert!(bj.contains("\"enabled\":true"));

    let doc_typo = Command::new(bin()).args(["doc", "clmp_int"]).output().unwrap();
    assert_eq!(doc_typo.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&doc_typo.stderr).contains("Did you mean 'clamp_int'"));
}

#[test]
fn test_init_templates_and_agent_md() {
    let dir = temp_dir("init_worker");
    let out = Command::new(bin())
        .args(["init", dir.to_str().unwrap(), "--template=worker", "--agent"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(dir.join("flow.toml").is_file());
    assert!(dir.join("main.fl").is_file());
    assert!(dir.join("worker.py").is_file());
    assert!(dir.join("tests").join("basic.fl").is_file());
    assert!(dir.join("AGENTS.md").is_file());

    let toml = fs::read_to_string(dir.join("flow.toml")).unwrap();
    assert!(toml.contains("cmd-worker:python*"));
    let agents = fs::read_to_string(dir.join("AGENTS.md")).unwrap();
    assert!(agents.contains("flow gate"));
}

#[test]
fn test_fmt_check_gate_and_directory_test_changed() {
    let dir = temp_dir("workflow");
    let helper = dir.join("helper.fl");
    let tfile = dir.join("t_math.fl");
    fs::write(&helper, "fn add1(n: Int) -> Int {\n  n + 1\n}\n").unwrap();
    fs::write(
        &tfile,
        "import \"./helper.fl\"\n\ntest \"alpha passes\" {\n  assert(add1(41) == 42, \"ok\")\n}\n\ntest \"beta passes\" {\n  assert(add1(0) == 1, \"ok\")\n}\n",
    )
    .unwrap();

    // fmt --check passes on canonical formatting
    let fmt_ok = Command::new(bin()).args(["fmt", helper.to_str().unwrap(), "--check"]).status().unwrap();
    assert_eq!(fmt_ok.code(), Some(0));

    // fmt --check returns exit 3 on unformatted file
    let ugly = dir.join("ugly.fl");
    fs::write(&ugly, "fn   add1(n:Int)->Int{n+1}\n").unwrap();
    let fmt_bad = Command::new(bin()).args(["fmt", ugly.to_str().unwrap(), "--check"]).status().unwrap();
    assert_eq!(fmt_bad.code(), Some(3));
    let _ = fs::remove_file(&ugly);

    // First test --changed run executes tests
    let r1 = Command::new(bin())
        .args(["test", dir.to_str().unwrap(), "--changed", "--json"])
        .output()
        .unwrap();
    assert_eq!(r1.status.code(), Some(0));
    let j1 = String::from_utf8_lossy(&r1.stdout);
    assert!(j1.contains("\"passed\":2"), "got: {}", j1);
    assert!(j1.contains("\"skipped_files\":0"), "got: {}", j1);

    // Second run skips unchanged files
    let r2 = Command::new(bin())
        .args(["test", dir.to_str().unwrap(), "--changed", "--json"])
        .output()
        .unwrap();
    assert_eq!(r2.status.code(), Some(0));
    let j2 = String::from_utf8_lossy(&r2.stdout);
    assert!(j2.contains("\"skipped_files\":2"), "got: {}", j2);

    // Modifying imported helper invalidates dependent test file
    fs::write(&helper, "fn add1(n: Int) -> Int {\n  n + 1\n}\n// touched\n").unwrap();
    let r3 = Command::new(bin())
        .args(["test", dir.to_str().unwrap(), "--changed", "--json"])
        .output()
        .unwrap();
    assert_eq!(r3.status.code(), Some(0));
    let j3 = String::from_utf8_lossy(&r3.stdout);
    assert!(j3.contains("\"passed\":2"), "expected rerun after import edit, got: {}", j3);

    // Filter runs only matching test
    let rf = Command::new(bin())
        .args(["test", dir.to_str().unwrap(), "--filter=alpha", "--json"])
        .output()
        .unwrap();
    assert_eq!(rf.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&rf.stdout).contains("\"passed\":1"));

    // Format helper & test file to canonical form, then run full gate
    assert_eq!(Command::new(bin()).args(["fmt", helper.to_str().unwrap(), "--write"]).status().unwrap().code(), Some(0));
    assert_eq!(Command::new(bin()).args(["fmt", tfile.to_str().unwrap(), "--write"]).status().unwrap().code(), Some(0));

    // Gate runs fmt --check + check + verify --strict-policy + test
    let gate = Command::new(bin())
        .args(["gate", dir.to_str().unwrap(), "--strict-policy", "--json"])
        .output()
        .unwrap();
    let gj = String::from_utf8_lossy(&gate.stdout);
    assert_eq!(gate.status.code(), Some(0), "gate failed: {}", gj);
    assert!(gj.contains("\"ok\":true"), "got: {}", gj);
    assert!(gj.contains("\"fmt_ok\":true"), "got: {}", gj);
    assert!(gj.contains("\"policy_ok\":true"), "got: {}", gj);
}

#[test]
fn test_doctor_and_completions() {
    let dir = temp_dir("doctor");
    let doc = Command::new(bin()).args(["doctor", dir.to_str().unwrap(), "--json"]).output().unwrap();
    assert!(doc.status.code() == Some(0) || doc.status.code() == Some(1));
    let dj = String::from_utf8_lossy(&doc.stdout);
    assert!(dj.contains("\"version\""), "got: {}", dj);
    assert!(dj.contains("\"variant\""), "got: {}", dj);

    for shell in ["powershell", "bash", "zsh", "fish"] {
        let out = Command::new(bin()).args(["completions", shell]).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "shell {} failed", shell);
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("gate") && text.contains("guide"), "shell {} missing cmds", shell);
    }
}

#[test]
fn test_cli_polish_help_colors_space_flags_repl_and_doctor() {
    // 1. Top-level help lists Networking & Security commands + global flags.
    let top = Command::new(bin()).args(["--help", "--color=never"]).output().unwrap();
    assert_eq!(top.status.code(), Some(0));
    let ts = String::from_utf8_lossy(&top.stdout);
    for cmd in ["serve", "replay-http", "trace", "keygen", "Global flags:", "-q, --quiet", "-v, --verbose"] {
        assert!(ts.contains(cmd), "top help missing {:?}:\n{}", cmd, ts);
    }
    assert!(!ts.contains("\x1b["), "unexpected ANSI under --color=never");

    // 2. --color=always emits ANSI styling.
    let colored = Command::new(bin()).args(["--help", "--color=always"]).output().unwrap();
    assert!(String::from_utf8_lossy(&colored.stdout).contains("\x1b[1m"), "expected ANSI bold");

    // 3. Subcommand help has real flag descriptions (no blank serve/init descriptions).
    let sh = Command::new(bin()).args(["serve", "--help"]).output().unwrap();
    let ss = String::from_utf8_lossy(&sh.stdout);
    assert!(ss.contains("RFC 6455") && ss.contains("TLS 1.3") && ss.contains("requests/sec"), "serve help:\n{}", ss);
    let ih = Command::new(bin()).args(["init", "--help"]).output().unwrap();
    assert!(String::from_utf8_lossy(&ih.stdout).contains("webhook") && String::from_utf8_lossy(&ih.stdout).contains("edge-proxy"));

    // 4. Space-separated flags (`--out out.flb`, `-q`) work identically to `=`.
    let dir = temp_dir("cli_polish");
    let src = dir.join("ok.fl");
    let out_flb = dir.join("space_out.flb");
    fs::write(&src, "print(7)\n").unwrap();
    let built = Command::new(bin())
        .args(["build", src.to_str().unwrap(), "--out", out_flb.to_str().unwrap(), "-q"])
        .output()
        .unwrap();
    assert_eq!(built.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&built.stderr));
    assert!(out_flb.exists(), "space-separated --out did not write .flb");

    // 5. `flow doctor` scans .fl files for missing slim-vs-full features.
    #[cfg(not(feature = "http"))]
    {
        let net_fl = dir.join("net.fl");
        fs::write(&net_fl, "import \"std/http\"\nlet _ = http_get(\"https://example.com\")\n").unwrap();
        let doc = Command::new(bin()).args(["doctor", dir.to_str().unwrap(), "--json"]).output().unwrap();
        let ds = String::from_utf8_lossy(&doc.stdout);
        assert!(ds.contains("\"missing_features\":[\"http\"]"), "doctor JSON:\n{}", ds);
    }

    // 6. Interactive REPL supports :help, :type, multi-line fn definition, :reset, and exit.
    let mut child = Command::new(bin())
        .arg("repl")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(b":help\n:type 1 + 2\nfn dbl(x: Int) -> Int {\n  x * 2\n}\ndbl(21)\n:reset\nexit\n").unwrap();
    }
    let rout = child.wait_with_output().unwrap();
    let rs = String::from_utf8_lossy(&rout.stdout);
    assert!(rs.contains(":type <expr>") && rs.contains("Int") && rs.contains("=> 42 : Int") && rs.contains("Session cleared."), "REPL got:\n{}", rs);
}
