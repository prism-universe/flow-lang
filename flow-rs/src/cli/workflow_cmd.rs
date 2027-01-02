//! Project & CI workflow commands: directory-aware `test` (with `--filter` and `--changed`),
//! single-command `gate` (`fmt --check -> check -> verify -> test`), and zero-dep `watch`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};

use flow::ast::{Program, TopItem};
use flow::capabilities::collect_capability_details;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::effects::{infer_effects, reverse_deps};
use flow::error::{json_escape, FlowError, SourceSpan};
use flow::fmt::format_source_preserving_comments;
use flow::fuzzer::{format_failure_call, fuzz_program};
use flow::interop::json_to_value;
use flow::lexer::Lexer;
use flow::loader::load_program;
use flow::parser::Parser;
use flow::stdlib::{parse_json, sha256_hex, JsonVal};
use flow::types::FlowType;
use flow::vm::{FlowVM, Value, VirtualEnv};

use super::args::CliArgs;
use super::output::{
    exit_code_for_error, exit_code_for_static_error, print_err, EXIT_OK, EXIT_POLICY,
    EXIT_RUNTIME, EXIT_STATIC, EXIT_USAGE,
};
use super::{build_policy_and_steps, compute_result_tid, compute_trust_receipt};

const CACHE_FILE: &str = ".flow-cache/test-hashes.json";

pub fn discover_fl_files(target: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if target.is_file() {
        out.push(target.to_path_buf());
        return out;
    }
    collect_fl_recursive(target, &mut out);
    out.sort();
    out
}

fn collect_fl_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if s.starts_with('.') || s == "target" || s == "node_modules" {
            continue;
        }
        if p.is_dir() {
            collect_fl_recursive(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("fl") {
            out.push(p);
        }
    }
}

fn compute_dependency_hash(file_path: &Path, source: &str) -> String {
    let mut visited = HashSet::new();
    let mut buf = String::new();
    hash_with_imports(file_path, Some(source), &mut visited, &mut buf);
    sha256_hex(buf.as_bytes())
}

fn hash_with_imports(path: &Path, known_src: Option<&str>, visited: &mut HashSet<PathBuf>, acc: &mut String) {
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(canon.clone()) {
        return;
    }
    let src = match known_src {
        Some(s) => s.to_string(),
        None => match fs::read_to_string(path) {
            Ok(s) => s,
            Err(_) => return,
        },
    };
    acc.push_str(&canon.to_string_lossy());
    acc.push('\0');
    acc.push_str(&src);
    acc.push('\0');

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if let Ok(toks) = Lexer::new(&src, path.to_string_lossy().as_ref()).tokenize() {
        if let Ok(prog) = Parser::new(toks).parse() {
            for item in &prog.items {
                if let TopItem::Import(imp) = item {
                    if !imp.path.starts_with("std/") {
                        let dep = parent.join(&imp.path);
                        hash_with_imports(&dep, None, visited, acc);
                    }
                }
            }
        }
    }
}

fn load_hash_cache(cache_root: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let p = cache_root.join(CACHE_FILE);
    let Ok(raw) = fs::read_to_string(p) else {
        return map;
    };
    if let Ok(JsonVal::Obj(obj)) = parse_json(&raw) {
        for (k, v) in obj {
            if let JsonVal::Str(s) = v {
                map.insert(k, s);
            }
        }
    }
    map
}

fn save_hash_cache(cache_root: &Path, cache: &BTreeMap<String, String>) {
    let p = cache_root.join(CACHE_FILE);
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let entries: Vec<String> = cache
        .iter()
        .map(|(k, v)| format!("{}:{}", json_escape(k), json_escape(v)))
        .collect();
    let _ = fs::write(p, format!("{{{}}}", entries.join(",")));
}

pub struct TestSummary {
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub files_run: usize,
    pub elapsed_ms: f64,
    pub failed_details: Vec<(String, String)>,
}

pub fn run_tests_on_file(
    args: &CliArgs,
    path: &str,
    source: &str,
    quiet: bool,
) -> Result<(usize, usize, Vec<(String, String)>), FlowError> {
    let program = load_program(source, path)?;
    let mut checker = TypeChecker::new();
    checker.check(&program)?;
    let result_tid = compute_result_tid(&checker);
    let cfg = flow::config::load_flow_toml(path);
    let (policy, max_steps) = build_policy_and_steps(args, path);

    let test_decls: Vec<_> = program
        .items
        .iter()
        .filter_map(|it| match it {
            TopItem::Test(t) => {
                if let Some(ref f) = args.filter {
                    if !t.name.contains(f.as_str()) {
                        return None;
                    }
                }
                Some(t.clone())
            }
            _ => None,
        })
        .collect();

    if test_decls.is_empty() {
        return Ok((0, 0, Vec::new()));
    }

    let base_items: Vec<TopItem> = program
        .items
        .iter()
        .filter(|it| !matches!(it, TopItem::Test(_)))
        .cloned()
        .collect();

    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut details = Vec::new();
    for t in &test_decls {
        let mut items = base_items.clone();
        items.push(TopItem::Expr(flow::ast::Expr::Block(t.body.clone())));
        let tprog = Program { items, span: t.span.clone() };
        let module = BytecodeCompiler::new(checker.variant_infos.clone(), checker.record_fields.clone())
            .with_proofs(&checker.contract_proofs)
            .compile(&tprog);
        let mut out = io::stdout();
        let mut vm = FlowVM::new(policy.clone(), &mut out);
        vm.result_type_id = result_tid;
        vm.record_fields = checker.record_fields.clone();
        let stem = Path::new(path).file_stem().and_then(|s| s.to_str()).unwrap_or("default");
        let base_dir = Path::new(path).parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        vm.snapshot_dir = Some(base_dir.join("__snapshots__").join(stem).to_string_lossy().to_string());
        vm.update_snapshots = args.update_snapshots;
        if args.virtual_env {
            let mut venv = VirtualEnv::default();
            if let Some(ref c) = cfg {
                venv.fs = c.mock_fs.clone();
                venv.env = c.mock_env.clone();
                venv.http = c.mock_http.clone();
            }
            vm.virtual_env = Some(venv);
        }
        if let Some(steps) = max_steps {
            vm.set_max_steps(steps);
        }
        if let Some(mb) = args.max_mem_mb.or_else(|| cfg.as_ref().and_then(|c| c.max_mem_mb)) {
            vm.set_max_mem_mb(mb);
        }
        if let Some(ms) = args.timeout_ms.or_else(|| cfg.as_ref().and_then(|c| c.timeout_ms)) {
            vm.set_timeout_ms(ms);
        }
        match vm.run(&module) {
            Ok(_) => {
                passed += 1;
                if !quiet {
                    println!("  PASS  {}", t.name);
                }
            }
            Err(err) => {
                failed += 1;
                details.push((format!("{}::{}", path, t.name), err.to_string()));
                if !quiet {
                    println!("  FAIL  {} — {}", t.name, err);
                }
            }
        }
    }
    Ok((passed, failed, details))
}

pub fn run_test_command(args: &CliArgs) -> ExitCode {
    let target_str = args.file.clone().unwrap_or_else(|| {
        if Path::new("tests").is_dir() {
            "tests".to_string()
        } else {
            ".".to_string()
        }
    });
    let target = Path::new(&target_str);
    if !target.exists() {
        let err = FlowError::new("IOError", "I001", format!("Path not found: {}", target_str), None);
        print_err(&err, None, args.json);
        return ExitCode::from(EXIT_USAGE);
    }

    let files = discover_fl_files(target);
    let cache_root = if target.is_dir() {
        target.to_path_buf()
    } else {
        target.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
    };
    let use_cache = args.changed && args.filter.is_none();
    let mut cache = if use_cache {
        load_hash_cache(&cache_root)
    } else {
        BTreeMap::new()
    };

    let start_all = Instant::now();
    let mut summary = TestSummary {
        passed: 0,
        failed: 0,
        skipped: 0,
        files_run: 0,
        elapsed_ms: 0.0,
        failed_details: Vec::new(),
    };

    for path in &files {
        let pstr = path.to_string_lossy().to_string();
        let src = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                let err = FlowError::new("IOError", "I001", format!("Failed reading {}: {}", pstr, e), None);
                print_err(&err, None, args.json);
                return ExitCode::from(EXIT_USAGE);
            }
        };
        let cache_key = fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .to_string();
        let dep_hash = if use_cache {
            compute_dependency_hash(path, &src)
        } else {
            String::new()
        };
        if use_cache && cache.get(&cache_key).map(String::as_str) == Some(dep_hash.as_str()) {
            summary.skipped += 1;
            continue;
        }
        summary.files_run += 1;
        if !args.json && files.len() > 1 {
            println!("Testing {}", pstr);
        }
        match run_tests_on_file(args, &pstr, &src, args.json) {
            Ok((p, f, dets)) => {
                summary.passed += p;
                summary.failed += f;
                summary.failed_details.extend(dets);
                if use_cache && f == 0 {
                    cache.insert(cache_key, dep_hash);
                }
            }
            Err(err) => {
                print_err(&err, Some(&src), args.json);
                return exit_code_for_static_error(&err);
            }
        }
        if args.fuzz {
            if let Ok(program) = load_program(&src, &pstr) {
                let mut checker = TypeChecker::new();
                if checker.check(&program).is_ok() {
                    let (tested, fails) = fuzz_program(&program, &checker, args.fuzz_iters, args.seed);
                    summary.passed += tested.saturating_sub(fails.len());
                    for fail in fails {
                        summary.failed += 1;
                        let call = format_failure_call(&fail);
                        summary.failed_details.push((
                            format!("{}::fuzz({})", pstr, fail.fn_name),
                            format!("[{}] {} — {}\n{}", fail.error_code, call, fail.error_message, fail.regression_test),
                        ));
                        if !args.json {
                            println!("  FUZZ FAIL  {} [{}] — {}", call, fail.error_code, fail.error_message);
                            println!("  Minimal regression test:\n{}", fail.regression_test);
                        }
                    }
                }
            }
        }
    }
    if use_cache && summary.failed == 0 {
        save_hash_cache(&cache_root, &cache);
    }
    summary.elapsed_ms = start_all.elapsed().as_secs_f64() * 1000.0;

    if args.json {
        let fails_json: Vec<String> = summary
            .failed_details
            .iter()
            .map(|(n, e)| format!("{{\"test\":{},\"error\":{}}}", json_escape(n), json_escape(e)))
            .collect();
        println!(
            "{{\"ok\":{},\"passed\":{},\"failed\":{},\"skipped_files\":{},\"files_run\":{},\"elapsed_ms\":{:.2},\"failures\":[{}]}}",
            if summary.failed == 0 { "true" } else { "false" },
            summary.passed,
            summary.failed,
            summary.skipped,
            summary.files_run,
            summary.elapsed_ms,
            fails_json.join(",")
        );
    } else if summary.passed == 0 && summary.failed == 0 && summary.skipped == 0 {
        println!("No test blocks found in {}", target_str);
    } else if summary.skipped > 0 {
        println!(
            "{} passed, {} failed, {} unchanged file(s) skipped ({:.1} ms)",
            summary.passed, summary.failed, summary.skipped, summary.elapsed_ms
        );
    } else {
        println!(
            "{} passed, {} failed ({:.1} ms)",
            summary.passed, summary.failed, summary.elapsed_ms
        );
    }

    if summary.failed == 0 {
        ExitCode::from(EXIT_OK)
    } else {
        ExitCode::from(EXIT_RUNTIME)
    }
}

pub fn run_gate(args: &CliArgs) -> ExitCode {
    let target_str = args.file.clone().unwrap_or_else(|| ".".to_string());
    let target = Path::new(&target_str);
    if !target.exists() {
        let err = FlowError::new("IOError", "I001", format!("Path not found: {}", target_str), None);
        print_err(&err, None, args.json);
        return ExitCode::from(EXIT_USAGE);
    }
    let files = discover_fl_files(target);
    if files.is_empty() {
        if args.json {
            println!("{{\"ok\":false,\"error\":\"No .fl files found\"}}");
        } else {
            eprintln!("No .fl files found in {}", target_str);
        }
        return ExitCode::from(EXIT_USAGE);
    }

    let mut fmt_issues = Vec::new();
    let mut static_issues = Vec::new();
    let mut policy_issues = Vec::new();
    let mut test_passed = 0usize;
    let mut test_failed = 0usize;

    for path in &files {
        let pstr = path.to_string_lossy().to_string();
        let src = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                let err = FlowError::new("IOError", "I001", format!("Failed reading {}: {}", pstr, e), None);
                print_err(&err, None, args.json);
                return ExitCode::from(EXIT_USAGE);
            }
        };
        // 1. fmt --check
        let toks = match Lexer::new(&src, &pstr).tokenize() {
            Ok(t) => t,
            Err(e) => {
                static_issues.push(format!("{}: {}", pstr, e));
                continue;
            }
        };
        let parsed = match Parser::new(toks).parse() {
            Ok(p) => p,
            Err(e) => {
                static_issues.push(format!("{}: {}", pstr, e));
                continue;
            }
        };
        let formatted = match format_source_preserving_comments(&src, &parsed) {
            Ok(s) => s,
            Err(reason) => {
                fmt_issues.push(format!("{}: {}", pstr, reason));
                src.clone()
            }
        };
        let src_clean = src.strip_prefix('\u{feff}').unwrap_or(&src);
        if formatted.replace("\r\n", "\n") != src_clean.replace("\r\n", "\n") {
            fmt_issues.push(pstr.clone());
        }
        // 2. check (with imports) + static contracts
        let program = match load_program(&src, &pstr) {
            Ok(p) => p,
            Err(e) => {
                static_issues.push(format!("{}: {}", pstr, e));
                continue;
            }
        };
        let mut checker = TypeChecker::new();
        if let Err(e) = checker.check(&program) {
            static_issues.push(format!("{}: {}", pstr, e));
            continue;
        }
        // 3. verify policy
        if args.strict_policy {
            let receipt = compute_trust_receipt(&pstr, &src, &program, &checker, args);
            if !receipt.policy_ok {
                policy_issues.push(format!(
                    "{}: undeclared capabilities {:?}",
                    pstr, receipt.missing_capabilities
                ));
            }
        }
        // 4. tests
        match run_tests_on_file(args, &pstr, &src, true) {
            Ok((p, f, _)) => {
                test_passed += p;
                test_failed += f;
            }
            Err(e) => {
                static_issues.push(format!("{}: {}", pstr, e));
            }
        }
    }

    let fmt_hard_fail = args.strict_fmt && !fmt_issues.is_empty();
    let ok = !fmt_hard_fail
        && static_issues.is_empty()
        && policy_issues.is_empty()
        && test_failed == 0;

    let advisory_warnings: Vec<String> = if args.strict_fmt {
        Vec::new()
    } else {
        fmt_issues.iter().map(|f| format!("needs formatting: {}", f)).collect()
    };

    if args.json {
        println!(
            "{{\"ok\":{},\"files\":{},\"fmt_ok\":{},\"fmt_advisory\":{},\"fmt_issues\":{},\"advisory_warnings\":{},\"check_ok\":{},\"static_issues\":{},\"policy_ok\":{},\"policy_issues\":{},\"tests\":{{\"passed\":{},\"failed\":{}}}}}",
            if ok { "true" } else { "false" },
            files.len(),
            if fmt_issues.is_empty() { "true" } else { "false" },
            if !args.strict_fmt && !fmt_issues.is_empty() { "true" } else { "false" },
            super::output::json_str_array(&fmt_issues),
            super::output::json_str_array(&advisory_warnings),
            if static_issues.is_empty() { "true" } else { "false" },
            super::output::json_str_array(&static_issues),
            if policy_issues.is_empty() { "true" } else { "false" },
            super::output::json_str_array(&policy_issues),
            test_passed,
            test_failed,
        );
    } else {
        println!("Flow Gate ({} file(s))", files.len());
        let fmt_status = if fmt_issues.is_empty() {
            "OK".to_string()
        } else if args.strict_fmt {
            format!("FAIL ({} file(s) need formatting)", fmt_issues.len())
        } else {
            format!("ADVISORY ({} file(s) need formatting)", fmt_issues.len())
        };
        println!("  fmt    {}", fmt_status);
        for f in &fmt_issues {
            println!("         run: flow fmt {} --write", f);
        }
        println!("  check  {}", if static_issues.is_empty() { "OK" } else { "FAIL" });
        for s in &static_issues {
            println!("         {}", s);
        }
        println!(
            "  policy {}",
            if !args.strict_policy {
                "SKIP (pass --strict-policy to enforce)"
            } else if policy_issues.is_empty() {
                "OK"
            } else {
                "DENIED"
            }
        );
        for p in &policy_issues {
            println!("         {}", p);
        }
        println!("  tests  {} passed, {} failed", test_passed, test_failed);
    }

    if !static_issues.is_empty() || fmt_hard_fail {
        ExitCode::from(EXIT_STATIC)
    } else if !policy_issues.is_empty() {
        ExitCode::from(EXIT_POLICY)
    } else if test_failed > 0 {
        ExitCode::from(EXIT_RUNTIME)
    } else {
        ExitCode::from(EXIT_OK)
    }
}

fn snapshot_mtimes(target: &Path) -> BTreeMap<PathBuf, SystemTime> {
    let mut snap = BTreeMap::new();
    for p in discover_fl_files(target) {
        if let Ok(meta) = fs::metadata(&p) {
            if let Ok(m) = meta.modified() {
                snap.insert(p, m);
            }
        }
    }
    snap
}

pub fn run_watch(args: &CliArgs) -> ExitCode {
    let target_str = args.file.clone().unwrap();
    let target = Path::new(&target_str);
    if !target.exists() {
        eprintln!("Path not found: {}", target_str);
        return ExitCode::from(EXIT_USAGE);
    }
    let mode = args.watch_mode.as_deref().unwrap_or("check");
    println!("Watching {} (mode: {}, 250ms poll — Ctrl+C to stop)", target_str, mode);
    let mut last = snapshot_mtimes(target);
    let _ = run_watch_once(args, target, mode);
    loop {
        std::thread::sleep(Duration::from_millis(250));
        let cur = snapshot_mtimes(target);
        if cur != last {
            last = cur;
            println!("\n--- change detected ---");
            let _ = run_watch_once(args, target, mode);
        }
    }
}

fn run_watch_once(args: &CliArgs, target: &Path, mode: &str) -> ExitCode {
    if mode == "test" {
        return run_test_command(args);
    }
    let files = discover_fl_files(target);
    let mut worst = EXIT_OK;
    for p in files {
        let pstr = p.to_string_lossy().to_string();
        let src = match fs::read_to_string(&p) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Failed reading {}: {}", pstr, e);
                worst = worst.max(EXIT_USAGE);
                continue;
            }
        };
        let res = (|| -> Result<(), FlowError> {
            let program = load_program(&src, &pstr)?;
            let mut checker = TypeChecker::new();
            checker.check(&program)?;
            match mode {
                "verify" => {
                    let r = compute_trust_receipt(&pstr, &src, &program, &checker, args);
                    println!("{}", super::format_trust_receipt_human(&pstr, &r));
                }
                "run" => {
                    let tid = compute_result_tid(&checker);
                    let rec_fields = checker.record_fields.clone();
                    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
                        .with_proofs(&checker.contract_proofs)
                        .compile(&program);
                    let (policy, max_steps) = build_policy_and_steps(args, &pstr);
                    let mut out = io::stdout();
                    let mut vm = FlowVM::new(policy, &mut out);
                    vm.result_type_id = tid;
                    vm.record_fields = rec_fields;
                    if let Some(s) = max_steps {
                        vm.set_max_steps(s);
                    }
                    let _ = vm.run(&module)?;
                }
                _ => {
                    println!("OK  {}", pstr);
                }
            }
            Ok(())
        })();
        if let Err(err) = res {
            print_err(&err, Some(&src), args.json);
            let _code = exit_code_for_error(&err);
            worst = EXIT_RUNTIME;
        }
    }
    ExitCode::from(worst)
}

pub fn run_map(args: &CliArgs) -> ExitCode {
    let target_str = args.file.clone().unwrap_or_else(|| ".".to_string());
    let target = Path::new(&target_str);
    if !target.exists() {
        let err = FlowError::new("IOError", "I001", format!("Path not found: {}", target_str), None);
        print_err(&err, None, args.json);
        return ExitCode::from(EXIT_USAGE);
    }
    let files = discover_fl_files(target);
    let mut json_files = Vec::new();
    for p in &files {
        let pstr = p.to_string_lossy().to_string();
        let Ok(src) = fs::read_to_string(p) else { continue };
        let Ok(prog) = load_program(&src, &pstr) else { continue };
        let mut checker = TypeChecker::new();
        if checker.check(&prog).is_err() {
            continue;
        }
        let effs = infer_effects(&prog);
        let (caps, _ffi) = collect_capability_details(&prog);
        let mut syms_human = Vec::new();
        let mut fns_json = Vec::new();
        let mut types_list = Vec::new();
        let mut enums_list = Vec::new();
        let mut tests_list = Vec::new();
        for item in &prog.items {
            match item {
                TopItem::Type(td) => {
                    types_list.push(td.name.clone());
                    syms_human.push(format!("  type {}", td.name));
                }
                TopItem::Enum(ed) => {
                    enums_list.push(ed.name.clone());
                    syms_human.push(format!("  enum {}", ed.name));
                }
                TopItem::Fn(f) => {
                    let (ptys, ret) = &checker.fn_sigs[&f.name];
                    let ps: Vec<String> = ptys.iter().map(|t| t.to_string()).collect();
                    let fe = effs.get(&f.name).cloned().unwrap_or_default();
                    let tag = if fe.is_empty() { "pure".to_string() } else { format!("eff:{}", fe.join(",")) };
                    let req_n = f.contracts.iter().filter(|c| c.kind == "require").count();
                    let ens_n = f.contracts.iter().filter(|c| c.kind == "ensure").count();
                    syms_human.push(format!(
                        "  fn {}({}) -> {} [{} | req:{} ens:{}]",
                        f.name, ps.join(", "), ret, tag, req_n, ens_n
                    ));
                    fns_json.push(format!(
                        "{{\"name\":{},\"sig\":{},\"effects\":{},\"require\":{},\"ensure\":{}}}",
                        json_escape(&f.name),
                        json_escape(&format!("({}) -> {}", ps.join(", "), ret)),
                        super::output::json_str_array(&fe),
                        req_n,
                        ens_n
                    ));
                }
                TopItem::ExternFn(ext) => {
                    syms_human.push(format!("  extern fn {}", ext.name));
                }
                TopItem::Test(t) => {
                    tests_list.push(t.name.clone());
                }
                _ => {}
            }
        }
        if args.json {
            json_files.push(format!(
                "{{\"file\":{},\"types\":{},\"enums\":{},\"capabilities\":{},\"tests\":{},\"functions\":[{}]}}",
                json_escape(&pstr),
                super::output::json_str_array(&types_list),
                super::output::json_str_array(&enums_list),
                super::output::json_str_array(&caps),
                super::output::json_str_array(&tests_list),
                fns_json.join(",")
            ));
        } else {
            let cap_lbl = if caps.is_empty() { "pure".to_string() } else { format!("caps: {}", caps.join(", ")) };
            println!("{} ({} · {} test(s))", pstr, cap_lbl, tests_list.len());
            for line in syms_human {
                println!("{}", line);
            }
        }
    }
    if args.json {
        println!("{{\"ok\":true,\"files\":[{}]}}", json_files.join(","));
    }
    ExitCode::from(EXIT_OK)
}

pub fn run_deps(args: &CliArgs) -> ExitCode {
    let target_sym = args.file.as_deref().unwrap_or("");
    let scope_str = args.extra_target.clone().unwrap_or_else(|| ".".to_string());
    let scope = Path::new(&scope_str);
    if !scope.exists() {
        let err = FlowError::new("IOError", "I001", format!("Path not found: {}", scope_str), None);
        print_err(&err, None, args.json);
        return ExitCode::from(EXIT_USAGE);
    }
    let files = discover_fl_files(scope);
    let mut hits_json = Vec::new();
    let mut total_hits = 0usize;
    for p in &files {
        let pstr = p.to_string_lossy().to_string();
        let Ok(src) = fs::read_to_string(p) else { continue };
        let Ok(prog) = load_program(&src, &pstr) else { continue };
        let has_target = prog.items.iter().any(|it| match it {
            TopItem::Fn(f) => f.name == target_sym,
            TopItem::ExternFn(e) => e.name == target_sym,
            _ => false,
        });
        if !has_target {
            continue;
        }
        let (callers, tests) = reverse_deps(&prog, target_sym);
        total_hits += 1;
        if args.json {
            hits_json.push(format!(
                "{{\"file\":{},\"affected_functions\":{},\"affected_tests\":{}}}",
                json_escape(&pstr),
                super::output::json_str_array(&callers),
                super::output::json_str_array(&tests)
            ));
        } else {
            println!("{} — impact of '{}'", pstr, target_sym);
            println!(
                "  callers: {}",
                if callers.is_empty() { "none".to_string() } else { callers.join(", ") }
            );
            println!(
                "  tests:   {}",
                if tests.is_empty() { "none".to_string() } else { tests.join(", ") }
            );
        }
    }
    if args.json {
        println!(
            "{{\"ok\":true,\"target\":{},\"matches\":[{}]}}",
            json_escape(target_sym),
            hits_json.join(",")
        );
    } else if total_hits == 0 {
        println!("No declaration named '{}' found under {}", target_sym, scope_str);
    }
    ExitCode::from(EXIT_OK)
}

pub fn run_bench(args: &CliArgs) -> ExitCode {
    let file_path = args.file.clone().unwrap();
    let src = match fs::read_to_string(&file_path) {
        Ok(s) => s,
        Err(_) => {
            let err = FlowError::new("IOError", "I001", format!("File not found: {}", file_path), None);
            print_err(&err, None, args.json);
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let program = match load_program(&src, &file_path) {
        Ok(p) => p,
        Err(e) => {
            print_err(&e, Some(&src), args.json);
            return exit_code_for_static_error(&e);
        }
    };
    let mut checker = TypeChecker::new();
    if let Err(e) = checker.check(&program) {
        print_err(&e, Some(&src), args.json);
        return exit_code_for_static_error(&e);
    }
    let result_tid = compute_result_tid(&checker);
    let rec_fields = checker.record_fields.clone();
    let fn_sig = args.fn_name.as_ref().and_then(|n| checker.fn_sigs.get(n).cloned());
    if let Some(ref fname) = args.fn_name {
        if fn_sig.is_none() {
            let err = FlowError::new("CliError", "R006", format!("Function '{}' not found in {}", fname, file_path), None);
            print_err(&err, None, args.json);
            return ExitCode::from(EXIT_USAGE);
        }
    }

    let call_args_template: Vec<Value> = if let (Some(ref fname), Some((ref ptys, _))) = (&args.fn_name, &fn_sig) {
        match args.fn_arg_json.as_deref() {
            None if ptys.is_empty() => Vec::new(),
            None => {
                let err = FlowError::new("CliError", "R006", format!("Function '{}' expects {} arg(s); pass --arg=<json>", fname, ptys.len()), None);
                print_err(&err, None, args.json);
                return ExitCode::from(EXIT_USAGE);
            }
            Some(raw) => {
                let jv = match parse_json(raw) {
                    Ok(v) => v,
                    Err(e) => {
                        let err = FlowError::new("CliError", "R006", format!("Invalid --arg JSON: {}", e), None);
                        print_err(&err, None, args.json);
                        return ExitCode::from(EXIT_USAGE);
                    }
                };
                match jv {
                    JsonVal::Arr(items) if items.len() == ptys.len() => {
                        let mut out = Vec::with_capacity(items.len());
                        for (it, ty) in items.iter().zip(ptys.iter()) {
                            match json_to_value(it, ty, &rec_fields, result_tid) {
                                Ok(v) => out.push(v),
                                Err(e) => {
                                    let err = FlowError::new("CliError", "R006", format!("Argument type error: {}", e), None);
                                    print_err(&err, None, args.json);
                                    return ExitCode::from(EXIT_USAGE);
                                }
                            }
                        }
                        out
                    }
                    single if ptys.len() == 1 => match json_to_value(&single, &ptys[0], &rec_fields, result_tid) {
                        Ok(v) => vec![v],
                        Err(e) => {
                            let err = FlowError::new("CliError", "R006", format!("Argument type error: {}", e), None);
                            print_err(&err, None, args.json);
                            return ExitCode::from(EXIT_USAGE);
                        }
                    },
                    _ => {
                        let err = FlowError::new("CliError", "R006", format!("Function '{}' expects {} argument(s)", fname, ptys.len()), None);
                        print_err(&err, None, args.json);
                        return ExitCode::from(EXIT_USAGE);
                    }
                }
            }
        }
    } else {
        Vec::new()
    };

    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
        .with_proofs(&checker.contract_proofs)
        .compile(&program);
    let (policy, max_steps) = build_policy_and_steps(args, &file_path);
    let budget = max_steps.unwrap_or(50_000_000);
    let span = SourceSpan { file: file_path.clone(), line: 1, col: 1, end_line: 1, end_col: 1 };
    let fn_slot = args.fn_name.as_ref().and_then(|n| module.global_names.iter().position(|g| g == n));

    let mut times_ms = Vec::with_capacity(args.bench_iters);
    let mut fuel_used = 0u64;
    for _ in 0..args.bench_iters {
        let mut sink = io::sink();
        let mut vm = FlowVM::new(policy.clone(), &mut sink);
        vm.result_type_id = result_tid;
        vm.record_fields = rec_fields.clone();
        vm.set_max_steps(budget);
        let t0 = Instant::now();
        let run_res = if let Some(slot) = fn_slot {
            if let Err(e) = vm.run(&module) {
                print_err(&e, Some(&src), args.json);
                return exit_code_for_error(&e);
            }
            let callee = vm.get_global(slot).cloned().unwrap();
            let before = vm.remaining_steps;
            let t_fn = Instant::now();
            let r = vm.call_value(callee, call_args_template.clone(), &span);
            let elapsed = t_fn.elapsed().as_secs_f64() * 1000.0;
            fuel_used = before.saturating_sub(vm.remaining_steps);
            times_ms.push(elapsed);
            r.map(|_| Value::Unit)
        } else {
            let r = vm.run(&module);
            let elapsed = t0.elapsed().as_secs_f64() * 1000.0;
            fuel_used = budget.saturating_sub(vm.remaining_steps);
            times_ms.push(elapsed);
            r
        };
        if let Err(e) = run_res {
            print_err(&e, Some(&src), args.json);
            return exit_code_for_error(&e);
        }
    }

    times_ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let min_ms = times_ms[0];
    let med_ms = times_ms[times_ms.len() / 2];
    let max_ms = times_ms[times_ms.len() - 1];
    let mean_ms = times_ms.iter().sum::<f64>() / times_ms.len() as f64;
    let label = args.fn_name.as_deref().unwrap_or(file_path.as_str());

    if args.json {
        println!(
            "{{\"ok\":true,\"target\":{},\"iters\":{},\"fuel_steps\":{},\"min_ms\":{:.4},\"median_ms\":{:.4},\"mean_ms\":{:.4},\"max_ms\":{:.4}}}",
            json_escape(label),
            args.bench_iters,
            fuel_used,
            min_ms,
            med_ms,
            mean_ms,
            max_ms
        );
    } else {
        println!(
            "bench {} ({} iters)\n  fuel:   {} VM steps (deterministic)\n  time:   min {:.3} ms · median {:.3} ms · mean {:.3} ms · max {:.3} ms",
            label, args.bench_iters, fuel_used, min_ms, med_ms, mean_ms, max_ms
        );
    }
    let _ = FlowType::Unit;
    ExitCode::from(EXIT_OK)
}
