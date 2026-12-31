//! Flow v0.6 CLI binary (zero external dependencies by default, deny-by-default sandbox).

use std::fs;
use std::io::{self, BufRead, Write};
use std::process::ExitCode;
use std::time::Instant;

use flow::ast::{Program, TopItem};
use flow::bind::{emit_dts, emit_json_schema, emit_pyi};
use flow::bytecode::disassemble;
use flow::capabilities::{collect_capability_details, CapabilityPolicy};
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::config::{init_project, load_flow_toml};
use flow::effects::infer_effects;
use flow::error::{json_escape, FlowError, SourceSpan};
use flow::flb::{read_flb, write_flb};
use flow::fmt::format_program;
use flow::interop::{json_to_value, value_to_json_strict, ExternAdapterSpec};
use flow::lexer::Lexer;
use flow::loader::load_program;
use flow::lsp::run_lsp_server;
use flow::parser::Parser;
use flow::pkg::add_package;
use flow::stdlib::parse_json;
use flow::stdlib_ext;
use flow::trace::{TraceRecorder, TraceReplayer};
use flow::types::FlowType;
use flow::vm::{FlowVM, Value};

struct CliArgs {
    command: String,
    file: Option<String>,
    json: bool,
    write: bool,
    trust: bool,
    strict_policy: bool,
    allow_all: bool,
    no_fs: bool,
    max_steps: Option<u64>,
    max_mem_mb: Option<u64>,
    timeout_ms: Option<u64>,
    record_trace: Option<String>,
    replay_trace: Option<String>,
    allow_read: Vec<String>,
    allow_write: Vec<String>,
    allow_net: Vec<String>,
    allow_env: Vec<String>,
    allow_ffi: Vec<String>,
    allow_db: Vec<String>,
    allow_wasm: Vec<String>,
    fn_name: Option<String>,
    fn_arg_json: Option<String>,
    bind_format: Option<String>,
    out_path: Option<String>,
}

fn format_version() -> String {
    let feats = stdlib_ext::enabled_features();
    if feats.is_empty() {
        format!("flow {}", env!("CARGO_PKG_VERSION"))
    } else {
        format!("flow {} (features: {})", env!("CARGO_PKG_VERSION"), feats.join(","))
    }
}

fn run_self_update(variant: &str, dry_run: bool) -> i32 {
    let repo_raw = "https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts";
    #[cfg(windows)]
    let (prog, cmd_args, display) = {
        let script = format!("$env:FLOW_VARIANT = '{}'; irm {}/install.ps1 | iex", variant, repo_raw);
        let disp = format!("powershell -NoProfile -ExecutionPolicy Bypass -Command \"{}\"", script);
        ("powershell", vec!["-NoProfile".to_string(), "-ExecutionPolicy".to_string(), "Bypass".to_string(), "-Command".to_string(), script], disp)
    };
    #[cfg(not(windows))]
    let (prog, cmd_args, display) = {
        let flag = if variant == "full" { " -s -- --full" } else { "" };
        let script = format!("curl -fsSL {}/install.sh | sh{}", repo_raw, flag);
        let disp = format!("sh -c \"{}\"", script);
        ("sh", vec!["-c".to_string(), script], disp)
    };

    if dry_run {
        println!("Would run ({}): {}", variant, display);
        return 0;
    }
    println!("Updating {} ({}) via verified official installer...", format_version(), variant);
    match std::process::Command::new(prog).args(&cmd_args).status() {
        Ok(st) if st.success() => 0,
        Ok(st) => st.code().unwrap_or(1),
        Err(e) => {
            eprintln!("Failed launching installer ({}): {}", prog, e);
            eprintln!("Run manually: {}", display);
            1
        }
    }
}

fn parse_args() -> Result<CliArgs, String> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.is_empty() {
        return Err("Usage: flow <run|check|verify|fix|inspect|dis|fmt|init|test|repl|lsp|add|--version> [file.fl] [flags]".to_string());
    }
    if matches!(raw[0].as_str(), "--version" | "-V" | "version") {
        println!("{}", format_version());
        std::process::exit(0);
    }
    if matches!(raw[0].as_str(), "--update" | "update") {
        let mut variant = if stdlib_ext::enabled_features().is_empty() { "slim" } else { "full" };
        let mut dry_run = false;
        for a in &raw[1..] {
            match a.as_str() {
                "--full" => variant = "full",
                "--slim" => variant = "slim",
                "--dry-run" => dry_run = true,
                other => return Err(format!("Unknown flag for update: {} (use --full, --slim, or --dry-run)", other)),
            }
        }
        std::process::exit(run_self_update(variant, dry_run));
    }
    if matches!(raw[0].as_str(), "--help" | "-h" | "help") {
        println!("flow {} — statically typed, contract-verified, sandboxed ADT language", env!("CARGO_PKG_VERSION"));
        println!("Usage: flow <run|build|check|verify|fix|inspect|dis|fmt|bind|init|test|repl|lsp|add|update|--update|--version> [file.fl|file.flb] [flags]");
        std::process::exit(0);
    }
    let command = raw[0].clone();
    if !matches!(command.as_str(), "run" | "build" | "check" | "verify" | "fix" | "inspect" | "dis" | "fmt" | "bind" | "init" | "test" | "repl" | "lsp" | "add") {
        return Err(format!("Unknown command: {}", command));
    }
    let mut file = None;
    let mut json = false;
    let mut write = false;
    let mut trust = false;
    let mut strict_policy = false;
    let mut allow_all = false;
    let mut no_fs = false;
    let mut max_steps: Option<u64> = None;
    let mut max_mem_mb: Option<u64> = None;
    let mut timeout_ms: Option<u64> = None;
    let mut record_trace: Option<String> = None;
    let mut replay_trace: Option<String> = None;
    let mut allow_read = Vec::new();
    let mut allow_write = Vec::new();
    let mut allow_net = Vec::new();
    let mut allow_env = Vec::new();
    let mut allow_ffi = Vec::new();
    let mut allow_db = Vec::new();
    let mut allow_wasm = Vec::new();
    let mut fn_name: Option<String> = None;
    let mut fn_arg_json: Option<String> = None;
    let mut bind_format: Option<String> = None;
    let mut out_path: Option<String> = None;

    for arg in &raw[1..] {
        if arg == "--json" {
            json = true;
        } else if arg == "--write" {
            write = true;
        } else if arg == "--trust" {
            trust = true;
        } else if arg == "--strict-policy" {
            strict_policy = true;
        } else if arg == "--allow-all" {
            allow_all = true;
        } else if arg == "--no-fs" {
            no_fs = true;
        } else if let Some(v) = arg.strip_prefix("--max-steps=") {
            max_steps = Some(v.parse::<u64>().map_err(|_| format!("Invalid --max-steps value: {}", v))?);
        } else if let Some(v) = arg.strip_prefix("--max-mem-mb=") {
            max_mem_mb = Some(v.parse::<u64>().ok().filter(|&n| n > 0).ok_or_else(|| format!("Invalid --max-mem-mb value: {}", v))?);
        } else if let Some(v) = arg.strip_prefix("--timeout-ms=") {
            timeout_ms = Some(v.parse::<u64>().ok().filter(|&n| n > 0).ok_or_else(|| format!("Invalid --timeout-ms value: {}", v))?);
        } else if let Some(v) = arg.strip_prefix("--record=") {
            record_trace = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--replay=") {
            replay_trace = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--allow-read=") {
            allow_read.push(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--allow-write=") {
            allow_write.push(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--allow-net=") {
            allow_net.push(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--allow-env=") {
            allow_env.push(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--allow-ffi=") {
            allow_ffi.push(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--allow-db=") {
            allow_db.push(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--allow-wasm=") {
            allow_wasm.push(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--fn=") {
            fn_name = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--arg=") {
            fn_arg_json = Some(v.to_string());
        } else if arg == "--pyi" {
            bind_format = Some("pyi".to_string());
        } else if arg == "--dts" {
            bind_format = Some("dts".to_string());
        } else if arg == "--json-schema" {
            bind_format = Some("json-schema".to_string());
        } else if let Some(v) = arg.strip_prefix("--out=") {
            out_path = Some(v.to_string());
        } else if arg == "--stdio" && command == "lsp" {
            // Accepted for compatibility with LSP clients (e.g. vscode-languageclient).
        } else if arg.starts_with("--") {
            return Err(format!("Unknown flag: {}", arg));
        } else if file.is_none() {
            file = Some(arg.clone());
        } else {
            return Err(format!("Unexpected argument: {}", arg));
        }
    }

    if record_trace.is_some() && replay_trace.is_some() {
        return Err("Cannot pass both --record and --replay simultaneously".to_string());
    }
    if !matches!(command.as_str(), "init" | "repl" | "lsp") && file.is_none() {
        return Err(format!("Command '{}' requires a file path", command));
    }

    Ok(CliArgs {
        command,
        file,
        json,
        write,
        trust,
        strict_policy,
        allow_all,
        no_fs,
        max_steps,
        max_mem_mb,
        timeout_ms,
        record_trace,
        replay_trace,
        allow_read,
        allow_write,
        allow_net,
        allow_env,
        allow_ffi,
        allow_db,
        allow_wasm,
        fn_name,
        fn_arg_json,
        bind_format,
        out_path,
    })
}

fn compute_result_tid(checker: &TypeChecker) -> u16 {
    let mut enum_names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    enum_names.sort();
    enum_names.dedup();
    enum_names.iter().position(|n| n == "Result").unwrap_or(0) as u16
}

fn build_policy_and_steps(args: &CliArgs, script_path: &str) -> (CapabilityPolicy, Option<u64>) {
    if args.allow_all {
        return (CapabilityPolicy::allow_all(), args.max_steps);
    }
    let has_cli_caps = !args.allow_read.is_empty()
        || !args.allow_write.is_empty()
        || !args.allow_net.is_empty()
        || !args.allow_env.is_empty()
        || !args.allow_ffi.is_empty()
        || !args.allow_db.is_empty()
        || !args.allow_wasm.is_empty()
        || args.no_fs;
    if !has_cli_caps {
        if let Some(cfg) = load_flow_toml(script_path) {
            return (cfg.to_policy(), args.max_steps.or(cfg.max_steps));
        }
    }
    let policy = CapabilityPolicy::with_dirs(
        !args.allow_read.is_empty() && !args.no_fs,
        !args.allow_write.is_empty() && !args.no_fs,
        !args.allow_net.is_empty(),
        !args.allow_env.is_empty(),
        !args.allow_ffi.is_empty(),
        args.allow_read.clone(),
        args.allow_write.clone(),
        args.allow_net.clone(),
        args.allow_env.clone(),
        args.allow_ffi.clone(),
    )
    .with_db_dirs(args.allow_db.clone())
    .with_wasm_dirs(args.allow_wasm.clone());
    (policy, args.max_steps)
}

fn json_str_array(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| json_escape(s)).collect();
    format!("[{}]", inner.join(", "))
}

fn build_inspect_json(program: &Program, checker: &TypeChecker) -> String {
    let (caps, ffi) = collect_capability_details(program);
    let fn_effects = infer_effects(program);
    let mut std_mods = checker.imported_std_modules.clone();
    std_mods.sort();
    std_mods.dedup();

    let mut types_json = Vec::new();
    let mut enums_json = Vec::new();
    let mut fns_json = Vec::new();
    let mut externs_json = Vec::new();
    let mut tests_json = Vec::new();

    for item in &program.items {
        match item {
            TopItem::Type(td) => {
                let mut fnames: Vec<&String> = checker.record_fields[&td.name].keys().collect();
                fnames.sort();
                let fs: Vec<String> = fnames
                    .iter()
                    .map(|k| format!("{}:{}", json_escape(k), json_escape(&checker.record_fields[&td.name][*k].to_string())))
                    .collect();
                types_json.push(format!("{{\"name\":{},\"fields\":{{{}}}}}", json_escape(&td.name), fs.join(",")));
            }
            TopItem::Enum(ed) => {
                let tps = json_str_array(&ed.type_params);
                let vs: Vec<String> = ed
                    .variants
                    .iter()
                    .map(|v| {
                        let pt = checker.enum_defs[&ed.name].variant_map[&v.name]
                            .payload_type
                            .as_ref()
                            .map(|t| json_escape(&t.to_string()))
                            .unwrap_or_else(|| "null".to_string());
                        format!("{{\"name\":{},\"payload\":{}}}", json_escape(&v.name), pt)
                    })
                    .collect();
                enums_json.push(format!(
                    "{{\"name\":{},\"type_params\":{},\"variants\":[{}]}}",
                    json_escape(&ed.name),
                    tps,
                    vs.join(",")
                ));
            }
            TopItem::Fn(f) => {
                let (ptypes, ret) = &checker.fn_sigs[&f.name];
                let ps: Vec<String> = f
                    .params
                    .iter()
                    .zip(ptypes.iter())
                    .map(|(p, t)| format!("{{\"name\":{},\"type\":{}}}", json_escape(&p.name), json_escape(&t.to_string())))
                    .collect();
                let cs: Vec<String> = f.contracts.iter().map(|c| c.kind.clone()).collect();
                let effs = fn_effects.get(&f.name).cloned().unwrap_or_default();
                let is_pure = effs.is_empty();
                fns_json.push(format!(
                    "{{\"name\":{},\"params\":[{}],\"return_type\":{},\"contracts\":{},\"effects\":{},\"pure\":{}}}",
                    json_escape(&f.name),
                    ps.join(","),
                    json_escape(&ret.to_string()),
                    json_str_array(&cs),
                    json_str_array(&effs),
                    if is_pure { "true" } else { "false" }
                ));
            }
            TopItem::ExternFn(ext) => {
                let (ptypes, ret) = &checker.fn_sigs[&ext.name];
                let ps: Vec<String> = ext
                    .params
                    .iter()
                    .zip(ptypes.iter())
                    .map(|(p, t)| format!("{{\"name\":{},\"type\":{}}}", json_escape(&p.name), json_escape(&t.to_string())))
                    .collect();
                let bind = ext.binding.as_deref().map(json_escape).unwrap_or_else(|| "null".to_string());
                let cs: Vec<String> = ext.contracts.iter().map(|c| c.kind.clone()).collect();
                externs_json.push(format!(
                    "{{\"name\":{},\"binding\":{},\"params\":[{}],\"return_type\":{},\"contracts\":{}}}",
                    json_escape(&ext.name),
                    bind,
                    ps.join(","),
                    json_escape(&ret.to_string()),
                    json_str_array(&cs)
                ));
            }
            TopItem::Test(t) => tests_json.push(t.name.clone()),
            _ => {}
        }
    }

    let proofs_json: Vec<String> = checker
        .contract_proofs
        .iter()
        .map(|p| {
            format!(
                "{{\"fn\":{},\"kind\":{},\"status\":{}}}",
                json_escape(&p.fn_name),
                json_escape(&p.kind),
                json_escape(p.status)
            )
        })
        .collect();

    let enabled_feats = stdlib_ext::enabled_features();
    format!(
        "{{\"ok\":true,\"types\":[{}],\"enums\":[{}],\"functions\":[{}],\"externs\":[{}],\"tests\":{},\"std_modules\":{},\"enabled_features\":{},\"required_capabilities\":{},\"required_ffi\":{},\"contract_proofs\":[{}]}}",
        types_json.join(","),
        enums_json.join(","),
        fns_json.join(","),
        externs_json.join(","),
        json_str_array(&tests_json),
        json_str_array(&std_mods),
        json_str_array(&enabled_feats),
        json_str_array(&caps),
        json_str_array(&ffi),
        proofs_json.join(",")
    )
}

fn run_tests(args: &CliArgs, path: &str, source: &str) -> Result<bool, FlowError> {
    let program = load_program(source, path)?;
    let mut checker = TypeChecker::new();
    checker.check(&program)?;
    let result_tid = compute_result_tid(&checker);
    let (policy, max_steps) = build_policy_and_steps(args, path);

    let test_decls: Vec<_> = program
        .items
        .iter()
        .filter_map(|it| match it {
            TopItem::Test(t) => Some(t.clone()),
            _ => None,
        })
        .collect();
    if test_decls.is_empty() {
        println!("No test blocks found in {}", path);
        return Ok(true);
    }

    let base_items: Vec<TopItem> = program
        .items
        .iter()
        .filter(|it| !matches!(it, TopItem::Test(_)))
        .cloned()
        .collect();

    let mut passed = 0usize;
    let mut failed = 0usize;
    let start_all = Instant::now();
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
        match vm.run(&module) {
            Ok(_) => {
                passed += 1;
                println!("  PASS  {}", t.name);
            }
            Err(err) => {
                failed += 1;
                println!("  FAIL  {} — {}", t.name, err);
            }
        }
    }
    let elapsed_ms = start_all.elapsed().as_secs_f64() * 1000.0;
    println!("{} passed, {} failed ({:.1} ms)", passed, failed, elapsed_ms);
    Ok(failed == 0)
}

fn run_repl() -> ExitCode {
    println!("Flow {} REPL (type 'exit' to quit)", env!("CARGO_PKG_VERSION"));
    let stdin = io::stdin();
    let mut history: Vec<String> = Vec::new();
    loop {
        print!("flow> ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        match stdin.lock().read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if matches!(trimmed, "exit" | "quit") {
            break;
        }
        let mut combined = history.join("\n");
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(trimmed);

        let res = (|| -> Result<(Value, String), FlowError> {
            let prog = load_program(&combined, "<repl>")?;
            let mut checker = TypeChecker::new();
            checker.check(&prog)?;
            let ty_str = checker.last_expr_type.as_ref().map(|t| t.to_string()).unwrap_or_else(|| "Unit".to_string());
            let tid = compute_result_tid(&checker);
            let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
                .with_proofs(&checker.contract_proofs)
                .compile(&prog);
            let mut out = io::stdout();
            let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
            vm.result_type_id = tid;
            let val = vm.run(&module)?;
            Ok((val, ty_str))
        })();

        match res {
            Ok((val, ty_str)) => {
                if trimmed.starts_with("let ") || trimmed.starts_with("fn ") || trimmed.starts_with("type ") || trimmed.starts_with("enum ") || trimmed.starts_with("import ") {
                    history.push(trimmed.to_string());
                } else {
                    println!("=> {} : {}", val.format_flow(), ty_str);
                }
            }
            Err(err) => {
                eprintln!("{}", err.format_human(Some(&combined)));
            }
        }
    }
    ExitCode::SUCCESS
}

fn line_col_to_byte_offset(src: &str, line1: usize, col1: usize) -> Option<usize> {
    let mut cur_line = 1usize;
    let mut cur_col = 1usize;
    for (idx, ch) in src.char_indices() {
        if cur_line == line1 && cur_col == col1 {
            return Some(idx);
        }
        if ch == '\n' {
            if cur_line == line1 {
                return Some(idx);
            }
            cur_line += 1;
            cur_col = 1;
        } else {
            cur_col += 1;
        }
    }
    if cur_line == line1 { Some(src.len()) } else { None }
}

fn apply_replacement_patch(source: &str, err: &FlowError) -> Option<String> {
    let repl = err.replacement.as_deref()?;
    let sp = err.span.as_ref()?;
    let (prefix, clean) = if let Some(rest) = source.strip_prefix('\u{feff}') {
        ("\u{feff}", rest)
    } else {
        ("", source)
    };
    let start = line_col_to_byte_offset(clean, sp.line, sp.col)?;
    let end = line_col_to_byte_offset(clean, sp.end_line, sp.end_col.max(sp.col))?;
    if end < start {
        return None;
    }
    let mut patched = String::with_capacity(source.len() + repl.len());
    patched.push_str(prefix);
    patched.push_str(&clean[..start]);
    patched.push_str(repl);
    patched.push_str(&clean[end..]);
    Some(patched)
}

struct TrustReceipt {
    source_sha256: String,
    required_capabilities: Vec<String>,
    allowed_capabilities: Vec<String>,
    missing_capabilities: Vec<String>,
    required_ffi: Vec<String>,
    unsafe_external_ffi: Vec<String>,
    proven_count: usize,
    runtime_count: usize,
    max_steps: Option<u64>,
    policy_ok: bool,
    config_found: bool,
}

fn compute_trust_receipt(
    script_path: &str,
    source: &str,
    program: &Program,
    checker: &TypeChecker,
    cli_args: &CliArgs,
) -> TrustReceipt {
    let (caps, ffi) = collect_capability_details(program);
    let proven_count = checker.contract_proofs.iter().filter(|p| p.status == "proven").count();
    let runtime_count = checker.contract_proofs.iter().filter(|p| p.status == "runtime").count();
    let unsafe_external_ffi: Vec<String> = ffi
        .iter()
        .filter(|t| t.starts_with("cmd:"))
        .cloned()
        .collect();

    let cfg = load_flow_toml(script_path);
    let config_found = cfg.is_some();
    let mut allowed_caps = Vec::new();
    let mut max_steps = cli_args.max_steps;

    let has_cli_caps = cli_args.allow_all
        || !cli_args.allow_read.is_empty()
        || !cli_args.allow_write.is_empty()
        || !cli_args.allow_net.is_empty()
        || !cli_args.allow_env.is_empty()
        || !cli_args.allow_ffi.is_empty()
        || !cli_args.allow_db.is_empty()
        || !cli_args.allow_wasm.is_empty()
        || cli_args.no_fs;

    if cli_args.allow_all {
        allowed_caps = ["db.sqlite", "env.read", "ffi.call", "fs.read", "fs.write", "net.http", "wasm.exec"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
    } else if has_cli_caps {
        if !cli_args.allow_read.is_empty() && !cli_args.no_fs { allowed_caps.push("fs.read".to_string()); }
        if !cli_args.allow_write.is_empty() && !cli_args.no_fs { allowed_caps.push("fs.write".to_string()); }
        if !cli_args.allow_net.is_empty() { allowed_caps.push("net.http".to_string()); }
        if !cli_args.allow_env.is_empty() { allowed_caps.push("env.read".to_string()); }
        if !cli_args.allow_ffi.is_empty() { allowed_caps.push("ffi.call".to_string()); }
        if !cli_args.allow_db.is_empty() { allowed_caps.push("db.sqlite".to_string()); }
        if !cli_args.allow_wasm.is_empty() { allowed_caps.push("wasm.exec".to_string()); }
    } else if let Some(ref c) = cfg {
        if !c.allow_read.is_empty() { allowed_caps.push("fs.read".to_string()); }
        if !c.allow_write.is_empty() { allowed_caps.push("fs.write".to_string()); }
        if !c.allow_net.is_empty() { allowed_caps.push("net.http".to_string()); }
        if !c.allow_env.is_empty() { allowed_caps.push("env.read".to_string()); }
        if !c.allow_ffi.is_empty() { allowed_caps.push("ffi.call".to_string()); }
        if !c.allow_db.is_empty() { allowed_caps.push("db.sqlite".to_string()); }
        if !c.allow_wasm.is_empty() { allowed_caps.push("wasm.exec".to_string()); }
        max_steps = max_steps.or(c.max_steps);
    }
    allowed_caps.sort();
    let missing_capabilities: Vec<String> = caps
        .iter()
        .filter(|c| !allowed_caps.contains(*c))
        .cloned()
        .collect();
    let policy_ok = missing_capabilities.is_empty();

    TrustReceipt {
        source_sha256: flow::stdlib::sha256_hex(source.as_bytes()),
        required_capabilities: caps,
        allowed_capabilities: allowed_caps,
        missing_capabilities,
        required_ffi: ffi,
        unsafe_external_ffi,
        proven_count,
        runtime_count,
        max_steps,
        policy_ok,
        config_found,
    }
}

fn format_trust_receipt_human(script_path: &str, r: &TrustReceipt) -> String {
    let caps_str = if r.required_capabilities.is_empty() {
        "none (pure computation)".to_string()
    } else {
        r.required_capabilities
            .iter()
            .map(|c| {
                if r.missing_capabilities.contains(c) {
                    format!("{} (UNDECLARED)", c)
                } else {
                    format!("{} (declared)", c)
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let fuel_str = match r.max_steps {
        Some(n) => format!("{} steps (R007)", n),
        None => "UNBOUNDED (pass --max-steps=<N> or set max_steps in flow.toml)".to_string(),
    };
    let escape_str = if r.unsafe_external_ffi.is_empty() {
        "none (no extern cmd: subprocesses)".to_string()
    } else {
        format!("WARNING — leaves VM sandbox: {}", r.unsafe_external_ffi.join(", "))
    };
    let policy_str = if r.policy_ok {
        if r.config_found {
            "OK — matches declared policy"
        } else {
            "OK — pure (deny-by-default)"
        }
    } else {
        "DENIED — undeclared capabilities requested"
    };
    format!(
        "── Flow Trust Receipt ──────────────────────────────\nFile:         {}\nSHA-256:      {}…\nContracts:    {} proven (elided), {} runtime-checked\nCapabilities: {}\nFuel bound:   {}\nVM escape:    {}\nPolicy:       {}\n────────────────────────────────────────────────────",
        script_path,
        &r.source_sha256[..16],
        r.proven_count,
        r.runtime_count,
        caps_str,
        fuel_str,
        escape_str,
        policy_str,
    )
}

fn build_verify_json(receipt: &TrustReceipt, program: &Program, checker: &TypeChecker) -> String {
    let proofs_json: Vec<String> = checker
        .contract_proofs
        .iter()
        .map(|p| {
            format!(
                "{{\"fn\":{},\"kind\":{},\"status\":{}}}",
                json_escape(&p.fn_name),
                json_escape(&p.kind),
                json_escape(p.status)
            )
        })
        .collect();
    let max_steps_json = match receipt.max_steps {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    };

    let fn_eff_map = infer_effects(program);
    let fn_eff_entries: Vec<String> = fn_eff_map
        .iter()
        .map(|(k, v)| format!("{}:{}", json_escape(k), json_str_array(v)))
        .collect();
    format!(
        "{{\"ok\":true,\"receipt_version\":1,\"source_sha256\":{},\"policy_ok\":{},\"fuel_bounded\":{},\"max_steps\":{},\"external_escape\":{},\"unsafe_external_ffi\":{},\"required_capabilities\":{},\"allowed_capabilities\":{},\"missing_capabilities\":{},\"required_ffi\":{},\"function_effects\":{{{}}},\"contracts\":{{\"proven\":{},\"runtime\":{},\"proofs\":[{}]}}}}",
        json_escape(&receipt.source_sha256),
        if receipt.policy_ok { "true" } else { "false" },
        if receipt.max_steps.is_some() { "true" } else { "false" },
        max_steps_json,
        if receipt.unsafe_external_ffi.is_empty() { "false" } else { "true" },
        json_str_array(&receipt.unsafe_external_ffi),
        json_str_array(&receipt.required_capabilities),
        json_str_array(&receipt.allowed_capabilities),
        json_str_array(&receipt.missing_capabilities),
        json_str_array(&receipt.required_ffi),
        fn_eff_entries.join(","),
        receipt.proven_count,
        receipt.runtime_count,
        proofs_json.join(",")
    )
}

fn print_err(err: &FlowError, source: Option<&str>, as_json: bool) {
    if as_json {
        eprintln!("{{\"ok\":false,\"error\":{}}}", err.to_json());
    } else {
        eprintln!("{}", err.format_human(source));
    }
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("{}", msg);
            return ExitCode::from(1);
        }
    };

    if args.command == "repl" {
        return run_repl();
    }
    if args.command == "lsp" {
        run_lsp_server();
        return ExitCode::SUCCESS;
    }
    if args.command == "add" {
        let pkg_path = args.file.as_deref().unwrap();
        return match add_package(pkg_path, args.trust) {
            Ok(entry) => {
                println!(
                    "Locked '{}' (sha256: {}..., capabilities: {:?}, ffi: {:?})",
                    entry.name,
                    &entry.sha256[..12],
                    entry.capabilities,
                    entry.ffi
                );
                ExitCode::SUCCESS
            }
            Err(msg) => {
                eprintln!("{}", msg);
                ExitCode::from(1)
            }
        };
    }

    if args.command == "init" {
        let dir = args.file.as_deref().unwrap_or(".");
        return match init_project(dir) {
            Ok(()) => {
                println!("Initialized Flow project in '{}'", dir);
                ExitCode::SUCCESS
            }
            Err(msg) => {
                eprintln!("{}", msg);
                ExitCode::from(1)
            }
        };
    }

    let file_path = args.file.clone().unwrap();

    // Direct Proof-Carrying Bytecode (.flb) path: zero parser/checker overhead!
    if file_path.ends_with(".flb") && matches!(args.command.as_str(), "run" | "verify") {
        let bundle = match read_flb(&file_path) {
            Ok(b) => b,
            Err(msg) => {
                let err = FlowError::new("BytecodeError", "R006", msg, None);
                print_err(&err, None, args.json);
                return ExitCode::from(1);
            }
        };
        if args.command == "verify" {
            println!("{}", bundle.receipt_json);
            return ExitCode::SUCCESS;
        }
        let cfg = load_flow_toml(&file_path);
        let (policy, max_steps) = build_policy_and_steps(&args, &file_path);
        let mut out = io::stdout();
        let mut vm = FlowVM::new(policy, &mut out);
        vm.result_type_id = bundle.result_type_id;
        if let Some(steps) = max_steps {
            vm.set_max_steps(steps);
        }
        if let Some(mb) = args.max_mem_mb.or_else(|| cfg.as_ref().and_then(|c| c.max_mem_mb)) {
            vm.set_max_mem_mb(mb);
        }
        if let Some(ms) = args.timeout_ms.or_else(|| cfg.as_ref().and_then(|c| c.timeout_ms)) {
            vm.set_timeout_ms(ms);
        }
        if args.record_trace.is_some() {
            vm.recorder = Some(TraceRecorder::new());
        }
        if let Some(ref rep_path) = args.replay_trace {
            match TraceReplayer::from_file(rep_path) {
                Ok(rep) => vm.replayer = Some(rep),
                Err(e) => {
                    print_err(&FlowError::new("ReplayError", "R010", e, None), None, args.json);
                    return ExitCode::from(1);
                }
            }
        }
        let run_res = vm.run(&bundle.module);
        if let (Some(ref rec_path), Some(ref rec)) = (&args.record_trace, &vm.recorder) {
            if let Err(e) = rec.write_to_file(rec_path) {
                print_err(&FlowError::new("RuntimeError", "R006", e, None), None, args.json);
                return ExitCode::from(1);
            }
        }
        return match run_res {
            Ok(_) => ExitCode::SUCCESS,
            Err(err) => {
                print_err(&err, None, args.json);
                ExitCode::from(1)
            }
        };
    }

    let source = match fs::read_to_string(&file_path) {
        Ok(s) => s,
        Err(_) => {
            let err = FlowError::new("IOError", "I001", format!("File not found: {}", file_path), None);
            print_err(&err, None, args.json);
            return ExitCode::from(1);
        }
    };

    if args.command == "fmt" {
        let res = (|| -> Result<String, FlowError> {
            let toks = Lexer::new(&source, &file_path).tokenize()?;
            let prog = Parser::new(toks).parse()?;
            Ok(format_program(&prog))
        })();
        return match res {
            Ok(formatted) => {
                if args.write {
                    if let Err(e) = fs::write(&file_path, &formatted) {
                        eprintln!("Failed writing {}: {}", file_path, e);
                        return ExitCode::from(1);
                    }
                } else {
                    print!("{}", formatted);
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                print_err(&err, Some(&source), args.json);
                ExitCode::from(1)
            }
        };
    }

    if args.command == "fix" {
        let mut current = source.clone();
        let mut applied = 0usize;
        for _ in 0..8 {
            let check_res = load_program(&current, &file_path).and_then(|prog| {
                let mut checker = TypeChecker::new();
                checker.check(&prog)
            });
            match check_res {
                Ok(()) => break,
                Err(err) => {
                    if let Some(patched) = apply_replacement_patch(&current, &err) {
                        if patched == current {
                            break;
                        }
                        current = patched;
                        applied += 1;
                    } else {
                        if args.write && applied > 0 {
                            let _ = fs::write(&file_path, &current);
                        }
                        print_err(&err, Some(&current), args.json);
                        return ExitCode::from(1);
                    }
                }
            }
        }
        if args.write && applied > 0 {
            if let Err(e) = fs::write(&file_path, &current) {
                eprintln!("Failed writing {}: {}", file_path, e);
                return ExitCode::from(1);
            }
        }
        if args.json {
            println!("{{\"ok\":true,\"patches_applied\":{}}}", applied);
        } else if args.write {
            println!("Applied {} fix(es) to {}", applied, file_path);
        } else {
            print!("{}", current);
        }
        return ExitCode::SUCCESS;
    }

    if args.command == "test" {
        return match run_tests(&args, &file_path, &source) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::from(1),
            Err(err) => {
                print_err(&err, Some(&source), args.json);
                ExitCode::from(1)
            }
        };
    }

    let res = (|| -> Result<(), FlowError> {
        let program = load_program(&source, &file_path)?;
        let mut checker = TypeChecker::new();
        checker.check(&program)?;
        match args.command.as_str() {
            "check" => {
                let (caps, ffi) = collect_capability_details(&program);
                if args.json {
                    if ffi.is_empty() {
                        println!("{{\"ok\": true, \"required_capabilities\": {}}}", json_str_array(&caps));
                    } else {
                        println!(
                            "{{\"ok\": true, \"required_capabilities\": {}, \"required_ffi\": {}}}",
                            json_str_array(&caps),
                            json_str_array(&ffi)
                        );
                    }
                }
            }
            "verify" => {
                let receipt = compute_trust_receipt(&file_path, &source, &program, &checker, &args);
                if args.json {
                    println!("{}", build_verify_json(&receipt, &program, &checker));
                } else {
                    println!("{}", format_trust_receipt_human(&file_path, &receipt));
                }
                if args.strict_policy && !receipt.policy_ok {
                    return Err(FlowError::new(
                        "PolicyError",
                        "R006",
                        format!(
                            "Strict policy check failed: undeclared capabilities {:?}",
                            receipt.missing_capabilities
                        ),
                        None,
                    )
                    .with_hint("Declare them in flow.toml or pass matching --allow-* flags."));
                }
            }
            "inspect" => {
                println!("{}", build_inspect_json(&program, &checker));
            }
            "build" => {
                let receipt = compute_trust_receipt(&file_path, &source, &program, &checker, &args);
                let receipt_json = build_verify_json(&receipt, &program, &checker);
                let result_tid = compute_result_tid(&checker);
                let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
                    .with_proofs(&checker.contract_proofs)
                    .compile(&program);
                let out_file = args.out_path.clone().unwrap_or_else(|| {
                    let p = std::path::Path::new(&file_path);
                    p.with_extension("flb").to_string_lossy().to_string()
                });
                write_flb(&out_file, &module, &receipt_json, result_tid).map_err(|e| {
                    FlowError::new("BytecodeError", "R006", e, None)
                })?;
                if args.json {
                    println!("{{\"ok\":true,\"output\":{},\"receipt\":{}}}", json_escape(&out_file), receipt_json);
                } else {
                    println!("Built {} ({} proven, {} runtime)", out_file, receipt.proven_count, receipt.runtime_count);
                }
            }
            "bind" => {
                let fmt = args.bind_format.as_deref().unwrap_or("json-schema");
                let output = match fmt {
                    "pyi" => emit_pyi(&program, &checker),
                    "dts" => emit_dts(&program, &checker),
                    "json-schema" => emit_json_schema(&program, &checker),
                    other => {
                        return Err(FlowError::new(
                            "CliError",
                            "R006",
                            format!("Unknown bind format '{}' (use --pyi, --dts, or --json-schema)", other),
                            None,
                        ));
                    }
                };
                print!("{}", output);
            }
            "dis" => {
                let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
                    .with_proofs(&checker.contract_proofs)
                    .compile(&program);
                println!("{}", disassemble(&module.main_code, 0));
            }
            "run" => {
                if args.strict_policy {
                    let receipt = compute_trust_receipt(&file_path, &source, &program, &checker, &args);
                    if !receipt.policy_ok {
                        return Err(FlowError::new(
                            "PolicyError",
                            "R006",
                            format!(
                                "Refused to execute under --strict-policy: undeclared capabilities {:?}",
                                receipt.missing_capabilities
                            ),
                            None,
                        )
                        .with_hint("Declare them in flow.toml or pass matching --allow-* flags."));
                    }
                }
                let result_tid = compute_result_tid(&checker);
                let rec_fields = checker.record_fields.clone();
                let cfg = load_flow_toml(&file_path);
                let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
                    .with_proofs(&checker.contract_proofs)
                    .compile(&program);
                let (policy, max_steps) = build_policy_and_steps(&args, &file_path);
                let mut out = io::stdout();
                let mut vm = FlowVM::new(policy, &mut out);
                vm.result_type_id = result_tid;
                vm.record_fields = rec_fields.clone();
                for (name, spec) in checker.extern_specs {
                    let ext_cfg = cfg.as_ref().and_then(|c| c.externs.get(&name));
                    let argv_override = ext_cfg.and_then(|e| if e.cmd.is_empty() { None } else { Some(e.cmd.clone()) });
                    let persistent = ext_cfg.and_then(|e| e.mode.as_deref()) == Some("persistent");
                    let timeout_ms = ext_cfg.and_then(|e| e.timeout_ms);
                    vm.extern_specs.insert(
                        name,
                        ExternAdapterSpec {
                            name: spec.name,
                            binding: spec.binding,
                            param_types: spec.param_types,
                            ret_type: spec.ret_type,
                            argv_override,
                            persistent,
                            timeout_ms,
                        },
                    );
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
                if args.record_trace.is_some() {
                    vm.recorder = Some(TraceRecorder::new());
                }
                if let Some(ref rep_path) = args.replay_trace {
                    let rep = TraceReplayer::from_file(rep_path).map_err(|e| {
                        FlowError::new("ReplayError", "R010", e, None)
                    })?;
                    vm.replayer = Some(rep);
                }
                let run_res = vm.run(&module);
                // Always flush recorded trace even if execution returned a runtime error (crucial for debugging failing runs!).
                if let (Some(ref rec_path), Some(ref rec)) = (&args.record_trace, &vm.recorder) {
                    if let Err(e) = rec.write_to_file(rec_path) {
                        return Err(FlowError::new("RuntimeError", "R006", e, None));
                    }
                }
                let _ = run_res?;

                if let Some(ref target_fn) = args.fn_name {
                    let (param_types, _) = checker.fn_sigs.get(target_fn).ok_or_else(|| {
                        FlowError::new(
                            "RuntimeError",
                            "R006",
                            format!("Function '{}' not found in {}", target_fn, file_path),
                            None,
                        )
                    })?;
                    let slot = module
                        .global_names
                        .iter()
                        .position(|n| n == target_fn)
                        .ok_or_else(|| {
                            FlowError::new(
                                "RuntimeError",
                                "R006",
                                format!("Function '{}' has no compiled global slot", target_fn),
                                None,
                            )
                        })?;
                    let callee = vm
                        .get_global(slot)
                        .cloned()
                        .ok_or_else(|| FlowError::new("RuntimeError", "R006", format!("Function '{}' unavailable", target_fn), None))?;
                    let call_args: Vec<Value> = match args.fn_arg_json.as_deref() {
                        None => {
                            if !param_types.is_empty() {
                                return Err(FlowError::new(
                                    "RuntimeError",
                                    "R006",
                                    format!("Function '{}' expects {} argument(s); pass --arg=<json>", target_fn, param_types.len()),
                                    None,
                                ));
                            }
                            Vec::new()
                        }
                        Some(raw_json) => {
                            let jv = parse_json(raw_json).map_err(|e| {
                                FlowError::new("RuntimeError", "R006", format!("Invalid --arg JSON: {}", e), None)
                            })?;
                            match jv {
                                flow::stdlib::JsonVal::Arr(items) => {
                                    // For a single List<T> parameter, pass the array directly unless it's a 1-element wrapper [[...]].
                                    let single_list_direct = param_types.len() == 1
                                        && matches!(param_types[0], FlowType::List(_))
                                        && !(items.len() == 1 && matches!(items[0], flow::stdlib::JsonVal::Arr(_)));
                                    if single_list_direct {
                                        vec![json_to_value(&flow::stdlib::JsonVal::Arr(items), &param_types[0], &rec_fields, result_tid).map_err(|e| {
                                            FlowError::new("RuntimeError", "R006", format!("Argument type error: {}", e), None)
                                        })?]
                                    } else {
                                        if items.len() != param_types.len() {
                                            return Err(FlowError::new(
                                                "RuntimeError",
                                                "R006",
                                                format!("Function '{}' expects {} argument(s), got {}", target_fn, param_types.len(), items.len()),
                                                None,
                                            ));
                                        }
                                        let mut conv = Vec::with_capacity(items.len());
                                        for (it, ty) in items.iter().zip(param_types.iter()) {
                                            conv.push(json_to_value(it, ty, &rec_fields, result_tid).map_err(|e| {
                                                FlowError::new("RuntimeError", "R006", format!("Argument type error: {}", e), None)
                                            })?);
                                        }
                                        conv
                                    }
                                }
                                single => {
                                    if param_types.len() != 1 {
                                        return Err(FlowError::new(
                                            "RuntimeError",
                                            "R006",
                                            format!("Function '{}' expects {} argument(s); pass a JSON array to --arg", target_fn, param_types.len()),
                                            None,
                                        ));
                                    }
                                    vec![json_to_value(&single, &param_types[0], &rec_fields, result_tid).map_err(|e| {
                                        FlowError::new("RuntimeError", "R006", format!("Argument type error: {}", e), None)
                                    })?]
                                }
                            }
                        }
                    };
                    let span = SourceSpan { file: file_path.clone(), line: 1, col: 1, end_line: 1, end_col: 1 };
                    let ret_val = vm.call_value(callee, call_args, &span)?;
                    if args.json {
                        let json_out = value_to_json_strict(&ret_val).map_err(|e| {
                            FlowError::new("RuntimeError", "R006", format!("Cannot serialize return value to JSON: {}", e), None)
                        })?;
                        println!("{{\"ok\":true,\"value\":{}}}", json_out);
                    } else {
                        println!("{}", ret_val.format_flow());
                    }
                }
            }
            _ => unreachable!(),
        }
        Ok(())
    })();

    if let Err(err) = res {
        print_err(&err, Some(&source), args.json);
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
