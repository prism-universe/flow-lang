//! Project & CI workflow commands: directory-aware `test` (with `--filter` and `--changed`),
//! single-command `gate` (`fmt --check -> check -> verify -> test`), and zero-dep `watch`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};

use flow::ast::{Program, TopItem};
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::error::{json_escape, FlowError};
use flow::fmt::format_program;
use flow::lexer::Lexer;
use flow::loader::load_program;
use flow::parser::Parser;
use flow::stdlib::{parse_json, sha256_hex, JsonVal};
use flow::vm::FlowVM;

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
        let formatted = format_program(&parsed);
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

    let ok = fmt_issues.is_empty()
        && static_issues.is_empty()
        && policy_issues.is_empty()
        && test_failed == 0;

    if args.json {
        println!(
            "{{\"ok\":{},\"files\":{},\"fmt_ok\":{},\"fmt_issues\":{},\"check_ok\":{},\"static_issues\":{},\"policy_ok\":{},\"policy_issues\":{},\"tests\":{{\"passed\":{},\"failed\":{}}}}}",
            if ok { "true" } else { "false" },
            files.len(),
            if fmt_issues.is_empty() { "true" } else { "false" },
            super::output::json_str_array(&fmt_issues),
            if static_issues.is_empty() { "true" } else { "false" },
            super::output::json_str_array(&static_issues),
            if policy_issues.is_empty() { "true" } else { "false" },
            super::output::json_str_array(&policy_issues),
            test_passed,
            test_failed,
        );
    } else {
        println!("Flow Gate ({} file(s))", files.len());
        println!("  fmt    {}", if fmt_issues.is_empty() { "OK" } else { "DIFF" });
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

    if !static_issues.is_empty() || !fmt_issues.is_empty() {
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
