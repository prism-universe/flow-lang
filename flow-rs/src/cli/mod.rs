//! Modular Flow CLI driver (zero external dependencies).

mod args;
mod docs_cmd;
mod help;
mod output;
mod workflow_cmd;

use std::fs;
use std::io::{self, BufRead, Write};
use std::process::ExitCode;

use flow::ast::{Program, TopItem};
use flow::bind::{emit_dts, emit_json_schema, emit_pyi, import_dts_signatures, import_py_signatures};
use flow::bytecode::disassemble;
use flow::capabilities::{collect_capability_details, CapabilityPolicy};
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::config::{init_project_with_options, load_flow_toml};
use flow::effects::infer_effects;
use flow::error::{json_escape, FlowError, SourceSpan};
use flow::flb::read_flb;
use flow::fmt::format_source_preserving_comments;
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

use args::{parse_args, CliArgs, ParseOutcome};
use output::{
    exit_code_for_error, exit_code_for_static_error, json_str_array, print_err, EXIT_OK,
    EXIT_POLICY, EXIT_REPLAY, EXIT_RUNTIME, EXIT_STATIC, EXIT_USAGE,
};

fn format_version() -> String {
    let feats = stdlib_ext::enabled_features();
    if feats.is_empty() {
        format!("flow {}", env!("CARGO_PKG_VERSION"))
    } else {
        format!("flow {} (features: {})", env!("CARGO_PKG_VERSION"), feats.join(","))
    }
}

fn run_self_update(variant: &str, dry_run: bool) -> ExitCode {
    let repo_raw = "https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts";
    #[cfg(windows)]
    let (prog, cmd_args, display) = {
        let script = format!("$env:FLOW_VARIANT = '{}'; irm {}/install.ps1 | iex", variant, repo_raw);
        let disp = format!("powershell -NoProfile -ExecutionPolicy Bypass -Command \"{}\"", script);
        (
            "powershell",
            vec![
                "-NoProfile".to_string(),
                "-ExecutionPolicy".to_string(),
                "Bypass".to_string(),
                "-Command".to_string(),
                script,
            ],
            disp,
        )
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
        return ExitCode::from(EXIT_OK);
    }
    println!("Updating {} ({}) via verified official installer...", format_version(), variant);
    match std::process::Command::new(prog).args(&cmd_args).status() {
        Ok(st) if st.success() => ExitCode::from(EXIT_OK),
        Ok(st) => ExitCode::from(st.code().unwrap_or(1).clamp(1, 255) as u8),
        Err(e) => {
            eprintln!("Failed launching installer ({}): {}", prog, e);
            eprintln!("Run manually: {}", display);
            ExitCode::from(EXIT_RUNTIME)
        }
    }
}

pub(crate) fn compute_result_tid(checker: &TypeChecker) -> u16 {
    let mut enum_names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    enum_names.sort();
    enum_names.dedup();
    enum_names.iter().position(|n| n == "Result").unwrap_or(0) as u16
}

pub(crate) fn build_policy_and_steps(args: &CliArgs, script_path: &str) -> (CapabilityPolicy, Option<u64>) {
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

fn repl_brace_delta(s: &str) -> i32 {
    let mut delta = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for ch in s.chars() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' | '(' | '[' => delta += 1,
            '}' | ')' | ']' => delta -= 1,
            _ => {}
        }
    }
    delta
}

fn run_repl() -> ExitCode {
    println!("Flow {} REPL (type ':help' for commands, 'exit' to quit)", env!("CARGO_PKG_VERSION"));
    let stdin = io::stdin();
    let mut history: Vec<String> = Vec::new();
    let mut pending = String::new();
    let mut depth: i32 = 0;

    loop {
        if pending.is_empty() {
            print!("flow> ");
        } else {
            print!("  ... ");
        }
        let _ = io::stdout().flush();
        let mut line = String::new();
        match stdin.lock().read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let trimmed = line.trim();
        if pending.is_empty() {
            if trimmed.is_empty() {
                continue;
            }
            if matches!(trimmed, "exit" | "quit" | ":q") {
                break;
            }
            if trimmed == ":help" {
                println!("REPL commands:");
                println!("  :help            Show this help");
                println!("  :type <expr>     Print static type without running");
                println!("  :load <file.fl>  Load definitions from a .fl file into session");
                println!("  :reset           Clear session definitions");
                println!("  :clear           Clear terminal screen");
                println!("  exit / quit      Exit REPL");
                continue;
            }
            if trimmed == ":reset" {
                history.clear();
                println!("Session cleared.");
                continue;
            }
            if trimmed == ":clear" {
                print!("\x1b[2J\x1b[1;1H");
                let _ = io::stdout().flush();
                continue;
            }
            if let Some(path) = trimmed.strip_prefix(":load ") {
                let p = path.trim();
                match fs::read_to_string(p) {
                    Ok(src) => match load_program(&src, p) {
                        Ok(prog) => {
                            let mut checker = TypeChecker::new();
                            if let Err(e) = checker.check(&prog) {
                                eprintln!("{}", e.format_human(Some(&src)));
                            } else {
                                history.push(src);
                                println!("Loaded {}", p);
                            }
                        }
                        Err(e) => eprintln!("{}", e.format_human(Some(&src))),
                    },
                    Err(e) => eprintln!("Failed reading {}: {}", p, e),
                }
                continue;
            }
            if let Some(expr) = trimmed.strip_prefix(":type ") {
                let mut combined = history.join("\n");
                if !combined.is_empty() { combined.push('\n'); }
                combined.push_str(expr.trim());
                match load_program(&combined, "<repl>").and_then(|prog| {
                    let mut checker = TypeChecker::new();
                    checker.check(&prog)?;
                    Ok(checker.last_expr_type.as_ref().map(|t| t.to_string()).unwrap_or_else(|| "Unit".to_string()))
                }) {
                    Ok(ty) => println!("{}", ty),
                    Err(e) => eprintln!("{}", e.format_human(Some(&combined))),
                }
                continue;
            }
        }

        if !pending.is_empty() {
            pending.push('\n');
        }
        pending.push_str(line.trim_end_matches(&['\r', '\n'][..]));
        depth += repl_brace_delta(&line);
        if depth > 0 {
            continue;
        }
        let input = std::mem::take(&mut pending);
        depth = 0;
        let input_trim = input.trim();
        if input_trim.is_empty() {
            continue;
        }

        let mut combined = history.join("\n");
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(input_trim);

        let res = (|| -> Result<(Value, String), FlowError> {
            let prog = load_program(&combined, "<repl>")?;
            let mut checker = TypeChecker::new();
            checker.check(&prog)?;
            let ty_str = checker.last_expr_type.as_ref().map(|t| t.to_string()).unwrap_or_else(|| "Unit".to_string());
            let tid = compute_result_tid(&checker);
            let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
                .with_proofs(&checker.contract_proofs)
                .with_proven_record_invariants(&checker.proven_record_invariants)
                .compile(&prog);
            let mut out = io::stdout();
            let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
            vm.result_type_id = tid;
            let val = vm.run(&module)?;
            Ok((val, ty_str))
        })();

        match res {
            Ok((val, ty_str)) => {
                if input_trim.starts_with("let ")
                    || input_trim.starts_with("fn ")
                    || input_trim.starts_with("pure ")
                    || input_trim.starts_with("memo ")
                    || input_trim.starts_with("type ")
                    || input_trim.starts_with("enum ")
                    || input_trim.starts_with("import ")
                {
                    history.push(input_trim.to_string());
                } else {
                    println!("=> {} : {}", val.format_flow(), ty_str);
                }
            }
            Err(err) => {
                eprintln!("{}", err.format_human(Some(&combined)));
            }
        }
    }
    ExitCode::from(EXIT_OK)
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
    if cur_line == line1 {
        Some(src.len())
    } else {
        None
    }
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

pub(crate) struct TrustReceipt {
    pub source_sha256: String,
    pub required_capabilities: Vec<String>,
    pub allowed_capabilities: Vec<String>,
    pub missing_capabilities: Vec<String>,
    pub required_ffi: Vec<String>,
    pub unsafe_external_ffi: Vec<String>,
    pub proven_count: usize,
    pub runtime_count: usize,
    pub max_steps: Option<u64>,
    pub policy_ok: bool,
    pub config_found: bool,
}

pub(crate) fn compute_trust_receipt(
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

pub(crate) fn format_trust_receipt_human(script_path: &str, r: &TrustReceipt) -> String {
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

fn resolve_pubkey_hex(pub_arg: &str) -> Result<String, FlowError> {
    let p = std::path::Path::new(pub_arg);
    if p.exists() {
        let s = fs::read_to_string(p).map_err(|e| {
            FlowError::new("IOError", "I001", format!("Failed reading public key file {:?}: {}", pub_arg, e), None)
        })?;
        return Ok(s.trim().to_string());
    }
    // Treat path-like arguments that do not exist as missing files rather than raw hex strings.
    let looks_like_path = pub_arg.contains('/')
        || pub_arg.contains('\\')
        || pub_arg.ends_with(".pub")
        || pub_arg.ends_with(".key");
    if looks_like_path {
        return Err(FlowError::new("IOError", "I001", format!("Public key file not found: {}", pub_arg), None));
    }
    Ok(pub_arg.trim().to_string())
}

fn collect_missing_features(program: &Program) -> Vec<String> {
    let mut called = Vec::new();
    for item in &program.items {
        fn scan_b(b: &flow::ast::Block, out: &mut Vec<String>) {
            for it in &b.items {
                match it {
                    flow::ast::BlockItem::Let(l) => scan_e(&l.value, out),
                    flow::ast::BlockItem::Assign { value, .. } => scan_e(value, out),
                    flow::ast::BlockItem::Expr(e) => scan_e(e, out),
                }
            }
        }
        fn scan_e(e: &flow::ast::Expr, out: &mut Vec<String>) {
            match e {
                flow::ast::Expr::Call { callee, args, .. } => {
                    if let flow::ast::Expr::Ident { name, .. } = callee.as_ref() {
                        out.push(name.clone());
                    }
                    scan_e(callee, out);
                    for a in args { scan_e(a, out); }
                }
                flow::ast::Expr::Pipe { left, target, .. } => {
                    scan_e(left, out);
                    scan_e(target, out);
                }
                flow::ast::Expr::Ident { name, .. } => out.push(name.clone()),
                flow::ast::Expr::Binary { left, right, .. } => { scan_e(left, out); scan_e(right, out); }
                flow::ast::Expr::Unary { operand, .. } | flow::ast::Expr::Try { expr: operand, .. } | flow::ast::Expr::Field { target: operand, .. } => scan_e(operand, out),
                flow::ast::Expr::Index { target, index, .. } => { scan_e(target, out); scan_e(index, out); }
                flow::ast::Expr::List { elements, .. } => { for x in elements { scan_e(x, out); } }
                flow::ast::Expr::RecordLit { base, fields, .. } => {
                    if let Some(b) = base { scan_e(b, out); }
                    for f in fields { scan_e(&f.value, out); }
                }
                flow::ast::Expr::Block(b) | flow::ast::Expr::DryRun { body: b, .. } | flow::ast::Expr::Sandbox { body: b, .. } => scan_b(b, out),
                flow::ast::Expr::If { cond, then_block, else_branch, .. } => {
                    scan_e(cond, out);
                    scan_b(then_block, out);
                    match else_branch {
                        Some(flow::ast::ElseBranch::Block(b)) => scan_b(b, out),
                        Some(flow::ast::ElseBranch::If(ei)) => scan_e(ei, out),
                        None => {}
                    }
                }
                flow::ast::Expr::Match { subject, arms, .. } => {
                    scan_e(subject, out);
                    for a in arms {
                        match &a.body {
                            flow::ast::ArmBody::Block(b) => scan_b(b, out),
                            flow::ast::ArmBody::Expr(ex) => scan_e(ex, out),
                        }
                    }
                }
                flow::ast::Expr::Lambda { body, .. } => match body.as_ref() {
                    flow::ast::ArmBody::Block(b) => scan_b(b, out),
                    flow::ast::ArmBody::Expr(ex) => scan_e(ex, out),
                },
                flow::ast::Expr::For { iter, body, .. } => { scan_e(iter, out); scan_b(body, out); }
                flow::ast::Expr::Loop { max_iters, body, else_branch, .. } => {
                    scan_e(max_iters, out);
                    scan_b(body, out);
                    if let Some(eb) = else_branch { scan_b(eb, out); }
                }
                flow::ast::Expr::Break { value: Some(v), .. } => scan_e(v, out),
                _ => {}
            }
        }
        match item {
            TopItem::Fn(f) => scan_b(&f.body, &mut called),
            TopItem::Let(l) => scan_e(&l.value, &mut called),
            TopItem::Expr(e) => scan_e(e, &mut called),
            TopItem::Test(t) => scan_b(&t.body, &mut called),
            _ => {}
        }
    }
    stdlib_ext::missing_features_for_builtins(&called)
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
    let witnesses = flow::fuzzer::find_counterexamples(program, checker, 64);
    let witness_json: Vec<String> = witnesses
        .iter()
        .map(|w| {
            format!(
                "{{\"fn\":{},\"call\":{},\"code\":{},\"message\":{}}}",
                json_escape(&w.fn_name),
                json_escape(&flow::fuzzer::format_failure_call(w)),
                json_escape(&w.error_code),
                json_escape(&w.error_message),
            )
        })
        .collect();
    let overflow_warns = flow::contracts::collect_overflow_warnings(program);
    let warn_json: Vec<String> = overflow_warns
        .iter()
        .map(|w| {
            format!(
                "{{\"fn\":{},\"op\":{},\"line\":{},\"message\":{}}}",
                json_escape(&w.fn_name),
                json_escape(&w.op),
                w.span.line,
                json_escape(&w.message),
            )
        })
        .collect();
    let trust_json: Vec<String> = checker
        .trust_overrides
        .iter()
        .map(|t| {
            format!(
                "{{\"file\":{},\"line\":{},\"col\":{},\"reason\":{}}}",
                json_escape(&t.file),
                t.line,
                t.col,
                json_escape(&t.reason),
            )
        })
        .collect();
    let missing_feats = collect_missing_features(program);
    format!(
        "{{\"ok\":true,\"receipt_version\":1,\"source_sha256\":{},\"policy_ok\":{},\"fuel_bounded\":{},\"max_steps\":{},\"external_escape\":{},\"unsafe_external_ffi\":{},\"required_capabilities\":{},\"allowed_capabilities\":{},\"missing_capabilities\":{},\"missing_features\":{},\"required_ffi\":{},\"function_effects\":{{{}}},\"counterexamples\":[{}],\"warnings\":[{}],\"trust_overrides\":[{}],\"contracts\":{{\"proven\":{},\"runtime\":{},\"proofs\":[{}]}}}}",
        json_escape(&receipt.source_sha256),
        if receipt.policy_ok { "true" } else { "false" },
        if receipt.max_steps.is_some() { "true" } else { "false" },
        max_steps_json,
        if receipt.unsafe_external_ffi.is_empty() { "false" } else { "true" },
        json_str_array(&receipt.unsafe_external_ffi),
        json_str_array(&receipt.required_capabilities),
        json_str_array(&receipt.allowed_capabilities),
        json_str_array(&receipt.missing_capabilities),
        json_str_array(&missing_feats),
        json_str_array(&receipt.required_ffi),
        fn_eff_entries.join(","),
        witness_json.join(","),
        warn_json.join(","),
        trust_json.join(","),
        receipt.proven_count,
        receipt.runtime_count,
        proofs_json.join(",")
    )
}

pub fn run() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let ver_line = format_version();
    let args = match parse_args(&raw, &ver_line) {
        Ok(ParseOutcome::ExitOk(text)) => {
            print!("{}", text);
            return ExitCode::from(EXIT_OK);
        }
        Ok(ParseOutcome::Run(a)) => a,
        Err(msg) => {
            eprintln!("{}", msg);
            return ExitCode::from(EXIT_USAGE);
        }
    };

    // Honor --color flag cleanly for future ANSI extensions.
    let _use_color = args.color.enabled(true);

    match args.command.as_str() {
        "update" => {
            let variant = args
                .update_variant
                .as_deref()
                .unwrap_or_else(|| if stdlib_ext::enabled_features().is_empty() { "slim" } else { "full" });
            return run_self_update(variant, args.dry_run);
        }
        "repl" => return run_repl(),
        "lsp" => {
            run_lsp_server();
            return ExitCode::from(EXIT_OK);
        }
        "guide" => return docs_cmd::run_guide(&args),
        "explain" => return docs_cmd::run_explain(&args),
        "doc" => return docs_cmd::run_doc(&args),
        "doctor" => return docs_cmd::run_doctor(&args),
        "completions" => return docs_cmd::run_completions(&args),
        "gate" => return workflow_cmd::run_gate(&args),
        "watch" => return workflow_cmd::run_watch(&args),
        "test" => return workflow_cmd::run_test_command(&args),
        "map" => return workflow_cmd::run_map(&args),
        "deps" => return workflow_cmd::run_deps(&args),
        "bench" => return workflow_cmd::run_bench(&args),
        "trace" => {
            let sub = args.file.as_deref().unwrap_or("");
            let trace_path = if sub == "inspect" {
                match args.extra_target.as_deref() {
                    Some(p) => p,
                    None => {
                        eprintln!("Usage: flow trace inspect <trace.json> [--json]");
                        return ExitCode::from(EXIT_USAGE);
                    }
                }
            } else {
                sub
            };
            return match flow::trace::format_trace_inspect(trace_path, args.json) {
                Ok(text) => {
                    print!("{}", text);
                    ExitCode::from(EXIT_OK)
                }
                Err(msg) => {
                    print_err(&FlowError::new("ReplayError", "R010", msg, None), None, args.json);
                    ExitCode::from(EXIT_REPLAY)
                }
            };
        }
        "serve" => {
            let file_path = args.file.clone().unwrap();
            let source = match fs::read_to_string(&file_path) {
                Ok(s) => s,
                Err(_) => {
                    print_err(&FlowError::new("IOError", "I001", format!("File not found: {}", file_path), None), None, args.json);
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let program = match load_program(&source, &file_path) {
                Ok(p) => p,
                Err(e) => {
                    print_err(&e, Some(&source), args.json);
                    return exit_code_for_static_error(&e);
                }
            };
            let mut checker = TypeChecker::new();
            let cfg = load_flow_toml(&file_path);
            if let Some(ref c) = cfg {
                if let Some(ref tm) = c.taint_check {
                    if matches!(tm.as_str(), "error" | "warn" | "off") {
                        checker.taint_mode = tm.clone();
                    }
                }
            }
            if let Err(e) = checker.check(&program) {
                print_err(&e, Some(&source), args.json);
                return exit_code_for_static_error(&e);
            }
            let result_tid = compute_result_tid(&checker);
            let mut rec_names: Vec<String> = checker.record_fields.keys().cloned().collect();
            rec_names.sort();
            let req_type_id = rec_names.iter().position(|n| n == "HttpReq").unwrap_or(0) as u32;
            let module = BytecodeCompiler::new(checker.variant_infos.clone(), checker.record_fields.clone())
                .with_proofs(&checker.contract_proofs)
                .with_proven_record_invariants(&checker.proven_record_invariants)
                .compile(&program);
            let flb_bytes = match flow::flb::encode_flb(&module, "{}", result_tid) {
                Ok(b) => b,
                Err(e) => {
                    print_err(&FlowError::new("BytecodeError", "R006", e, None), None, args.json);
                    return ExitCode::from(EXIT_RUNTIME);
                }
            };
            let (policy, max_steps) = build_policy_and_steps(&args, &file_path);
            let scfg = flow::server::ServeConfig {
                host: args.serve_host.clone(),
                port: args.serve_port,
                max_conns: args.max_conns,
                workers: args.serve_workers,
                max_body_bytes: args.max_body_bytes,
                header_timeout_ms: args.header_timeout_ms,
                body_timeout_ms: args.body_timeout_ms,
                rate_limit_rps: args.rate_limit_rps,
                keep_alive: args.keep_alive,
                tls_cert: args.tls_cert.clone(),
                tls_key: args.tls_key.clone(),
                max_steps,
                max_mem_mb: args.max_mem_mb.or_else(|| cfg.as_ref().and_then(|c| c.max_mem_mb)),
                timeout_ms: args.timeout_ms.or_else(|| cfg.as_ref().and_then(|c| c.timeout_ms)),
                policy,
                record_failures_dir: args.record_failures.clone(),
                access_logs: true,
                handler_name: args.fn_name.clone().unwrap_or_else(|| "handle".to_string()),
                ws_handler_name: args.ws_fn.clone(),
            };
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            flow::server::install_shutdown_signal(stop.clone());
            let banner_tls = args.tls_cert.is_some();
            let banner_ws = args.ws_fn.clone();
            let banner_workers = if args.serve_workers == 0 { args.max_conns.clamp(1, 256).min(16) } else { args.serve_workers.clamp(1, args.max_conns.clamp(1, 256)) };
            let banner_rl = args.rate_limit_rps;
            let banner_fuel = max_steps;
            let banner_mem = args.max_mem_mb.or_else(|| cfg.as_ref().and_then(|c| c.max_mem_mb));
            let banner_quiet = args.quiet;
            let res = flow::server::serve_flb(flb_bytes, req_type_id, scfg, stop, |addr| {
                let scheme = if banner_tls { "https" } else { "http" };
                if args.json {
                    println!("{{\"ok\":true,\"listening\":{},\"tls\":{}}}", json_escape(&addr.to_string()), banner_tls);
                } else if !banner_quiet {
                    let ws_part = banner_ws.as_deref().map(|w| format!(" · ws={}", w)).unwrap_or_default();
                    let rl_part = banner_rl.map(|r| format!(" · rl={}rps", r)).unwrap_or_default();
                    let fuel_part = banner_fuel.map(|f| format!("{} steps", f)).unwrap_or_else(|| "unbounded".to_string());
                    let mem_part = banner_mem.map(|m| format!(" · {}MB", m)).unwrap_or_default();
                    let use_color = args.color.enabled(false);
                    let badge = output::green(&output::bold("READY", use_color), use_color);
                    println!(
                        "{} {}://{} (tls={} · workers={}{}{}, fuel={}{}) · /healthz /metrics",
                        badge, scheme, addr, if banner_tls { "on" } else { "off" }, banner_workers, ws_part, rl_part, fuel_part, mem_part
                    );
                }
            });
            return match res {
                Ok(()) => ExitCode::from(EXIT_OK),
                Err(e) => {
                    eprintln!("Server error: {}", e);
                    ExitCode::from(EXIT_RUNTIME)
                }
            };
        }
        "replay-http" => {
            let req_path = args.file.clone().unwrap();
            let Some(fl_path) = args.extra_target.clone() else {
                eprintln!("Usage: flow replay-http <req.json> <file.fl> [--body=<str|@path>] [--replay=<trace.json>] [--fn=<name>] [--json]");
                return ExitCode::from(EXIT_USAGE);
            };
            let sidecar = match fs::read_to_string(&req_path) {
                Ok(s) => s,
                Err(_) => {
                    print_err(&FlowError::new("IOError", "I001", format!("File not found: {}", req_path), None), None, args.json);
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let source = match fs::read_to_string(&fl_path) {
                Ok(s) => s,
                Err(_) => {
                    print_err(&FlowError::new("IOError", "I001", format!("File not found: {}", fl_path), None), None, args.json);
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let program = match load_program(&source, &fl_path) {
                Ok(p) => p,
                Err(e) => {
                    print_err(&e, Some(&source), args.json);
                    return exit_code_for_static_error(&e);
                }
            };
            let mut checker = TypeChecker::new();
            if let Err(e) = checker.check(&program) {
                print_err(&e, Some(&source), args.json);
                return exit_code_for_static_error(&e);
            }
            let mut vnames: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
            vnames.sort();
            vnames.dedup();
            let result_tid = vnames.iter().position(|n| n == "Result").unwrap_or(0) as u16;
            let mut rnames: Vec<String> = checker.record_fields.keys().cloned().collect();
            rnames.sort();
            let req_type_id = rnames.iter().position(|n| n == "HttpReq").unwrap_or(0) as u32;
            let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
                .with_proofs(&checker.contract_proofs)
                .with_proven_record_invariants(&checker.proven_record_invariants)
                .compile(&program);
            let flb_bytes = match flow::flb::encode_flb(&module, "{}", result_tid) {
                Ok(b) => b,
                Err(msg) => {
                    eprintln!("FLB encode error: {}", msg);
                    return ExitCode::from(EXIT_RUNTIME);
                }
            };
            let body_owned = match args.body_override.as_deref() {
                Some(raw) if raw.starts_with('@') => match fs::read_to_string(&raw[1..]) {
                    Ok(s) => Some(s),
                    Err(_) => {
                        print_err(&FlowError::new("IOError", "I001", format!("Body file not found: {}", &raw[1..]), None), None, args.json);
                        return ExitCode::from(EXIT_USAGE);
                    }
                },
                Some(raw) => Some(raw.to_string()),
                None => None,
            };
            let handler = args.fn_name.as_deref().unwrap_or("handle");
            let auto_trace: Option<String> = if args.replay_trace.is_none() {
                req_path.strip_suffix(".req.json").and_then(|stem| {
                    let candidate = format!("{}.trace.json", stem);
                    if std::path::Path::new(&candidate).is_file() { Some(candidate) } else { None }
                })
            } else {
                None
            };
            let effective_trace = args.replay_trace.as_deref().or(auto_trace.as_deref());
            if args.verbose && !args.json {
                if let Some(tp) = effective_trace {
                    eprintln!("Using trace file: {}", tp);
                }
            }
            let (replay_policy, replay_steps) = if load_flow_toml(&fl_path).is_some() {
                build_policy_and_steps(&args, &fl_path)
            } else {
                (CapabilityPolicy::deny_all(), args.max_steps)
            };
            let report = match flow::server::replay_http_sidecar(
                &sidecar,
                &flb_bytes,
                req_type_id,
                handler,
                body_owned.as_deref(),
                effective_trace,
                replay_policy,
                replay_steps,
            ) {
                Ok(r) => r,
                Err(msg) => {
                    eprintln!("replay-http error: {}", msg);
                    return ExitCode::from(EXIT_REPLAY);
                }
            };
            if args.json {
                let hash_json = match report.body_hash_match {
                    Some(true) => "true",
                    Some(false) => "false",
                    None => "null",
                };
                let err_json = report.handler_error.as_deref().map(json_escape).unwrap_or_else(|| "null".to_string());
                println!(
                    "{{\"request_id\":{},\"status\":{},\"fuel_used\":{},\"body_hash_match\":{},\"body\":{},\"error\":{}}}",
                    json_escape(&report.request_id),
                    report.status,
                    report.fuel_used,
                    hash_json,
                    json_escape(&report.body),
                    err_json,
                );
            } else {
                println!(
                    "Replay {} -> status={} fuel={}{}",
                    report.request_id,
                    report.status,
                    report.fuel_used,
                    match report.body_hash_match {
                        Some(true) => " body_sha256=MATCH",
                        Some(false) => " body_sha256=MISMATCH",
                        None => "",
                    }
                );
                if let Some(ref e) = report.handler_error {
                    println!("Error: {}", e);
                } else if !report.body.is_empty() {
                    println!("{}", report.body);
                }
            }
            return if report.handler_error.is_some() {
                ExitCode::from(EXIT_RUNTIME)
            } else {
                ExitCode::from(EXIT_OK)
            };
        }
        "keygen" => {
            let prefix = args.out_path.clone().unwrap_or_else(|| "flow".to_string());
            match flow::flb::ed25519_keygen() {
                Ok((priv_hex, pub_hex)) => {
                    let key_path = format!("{}.ed25519.key", prefix);
                    let pub_path = format!("{}.ed25519.pub", prefix);
                    let mut opts = fs::OpenOptions::new();
                    opts.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600);
                    }
                    let mut kf = match opts.open(&key_path) {
                        Ok(f) => f,
                        Err(e) => {
                            eprintln!("Failed creating private key {} (refusing to overwrite existing key): {}", key_path, e);
                            return ExitCode::from(EXIT_RUNTIME);
                        }
                    };
                    if let Err(e) = kf.write_all(format!("{}\n", priv_hex).as_bytes()) {
                        eprintln!("Failed writing private key {}: {}", key_path, e);
                        return ExitCode::from(EXIT_RUNTIME);
                    }
                    if let Err(e) = fs::write(&pub_path, format!("{}\n", pub_hex)) {
                        eprintln!("Failed writing public key {}: {}", pub_path, e);
                        return ExitCode::from(EXIT_RUNTIME);
                    }
                    if args.json {
                        println!(
                            "{{\"ok\":true,\"algorithm\":\"ed25519\",\"private_key\":{},\"public_key\":{},\"pubkey_hex\":{}}}",
                            json_escape(&key_path),
                            json_escape(&pub_path),
                            json_escape(&pub_hex)
                        );
                    } else {
                        println!("Generated Ed25519 keypair:\n  Private: {}\n  Public:  {}\n  Pubkey:  {}", key_path, pub_path, pub_hex);
                    }
                    return ExitCode::from(EXIT_OK);
                }
                Err(msg) => {
                    eprintln!("keygen error: {}", msg);
                    return ExitCode::from(EXIT_RUNTIME);
                }
            }
        }
        "bind" if args.from_py.is_some() || args.from_dts.is_some() => {
            let (path, is_py) = if let Some(ref p) = args.from_py {
                (p.as_str(), true)
            } else {
                (args.from_dts.as_deref().unwrap(), false)
            };
            let src = match fs::read_to_string(path) {
                Ok(s) => s,
                Err(_) => {
                    let err = FlowError::new("IOError", "I001", format!("File not found: {}", path), None);
                    print_err(&err, None, args.json);
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let out = if is_py {
                import_py_signatures(&src, path)
            } else {
                import_dts_signatures(&src, path)
            };
            print!("{}", out);
            return ExitCode::from(EXIT_OK);
        }
        "add" => {
            let pkg_path = args.file.as_deref().unwrap();
            return match add_package(pkg_path, args.trust) {
                Ok(entry) => {
                    if args.json {
                        println!(
                            "{{\"ok\":true,\"name\":{},\"sha256\":{},\"capabilities\":{},\"ffi\":{}}}",
                            json_escape(&entry.name),
                            json_escape(&entry.sha256),
                            json_str_array(&entry.capabilities),
                            json_str_array(&entry.ffi),
                        );
                    } else {
                        println!(
                            "Locked '{}' (sha256: {}..., capabilities: {:?}, ffi: {:?})",
                            entry.name,
                            &entry.sha256[..12],
                            entry.capabilities,
                            entry.ffi
                        );
                    }
                    ExitCode::from(EXIT_OK)
                }
                Err(msg) => {
                    eprintln!("{}", msg);
                    ExitCode::from(EXIT_POLICY)
                }
            };
        }
        "init" => {
            let dir = args.file.as_deref().unwrap_or(".");
            let tpl = args.template.as_deref().unwrap_or("cli");
            let agents_md = if args.agent {
                Some(docs_cmd::build_guide_markdown("ai"))
            } else {
                None
            };
            return match init_project_with_options(dir, tpl, agents_md.as_deref()) {
                Ok(()) => {
                    if args.json {
                        println!(
                            "{{\"ok\":true,\"dir\":{},\"template\":{},\"agents_md\":{}}}",
                            json_escape(dir),
                            json_escape(tpl),
                            if args.agent { "true" } else { "false" },
                        );
                    } else {
                        println!(
                            "Initialized Flow project in '{}' (template: {}{})",
                            dir,
                            tpl,
                            if args.agent { ", AGENTS.md generated" } else { "" }
                        );
                    }
                    ExitCode::from(EXIT_OK)
                }
                Err(msg) => {
                    eprintln!("{}", msg);
                    ExitCode::from(EXIT_USAGE)
                }
            };
        }
        _ => {}
    }

    let file_path = args.file.clone().unwrap();

    // Direct Proof-Carrying Bytecode (.flb) path: zero parser/checker overhead!
    if file_path.ends_with(".flb") && matches!(args.command.as_str(), "run" | "verify") {
        let bundle = match read_flb(&file_path) {
            Ok(b) => b,
            Err(msg) => {
                let err = FlowError::new("BytecodeError", "R006", msg, None);
                print_err(&err, None, args.json);
                return ExitCode::from(EXIT_POLICY);
            }
        };
        let raw_bytes = match fs::read(&file_path) {
            Ok(b) => b,
            Err(e) => {
                print_err(&FlowError::new("IOError", "I001", format!("Failed reading {}: {}", file_path, e), None), None, args.json);
                return ExitCode::from(EXIT_USAGE);
            }
        };
        // Enforce explicit `--pubkey=` on BOTH `flow run` and `flow verify`,
        // and auto-verify any embedded `FSIG` trailer during `flow verify`.
        let mut verified_sig: Option<flow::flb::FlbSignatureInfo> = None;
        if let Some(ref pub_arg) = args.pubkey {
            let pub_hex = match resolve_pubkey_hex(pub_arg) {
                Ok(h) => h,
                Err(err) => {
                    print_err(&err, None, args.json);
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            match flow::flb::verify_flb_signature(&raw_bytes, Some(&pub_hex)) {
                Ok(sig_info) => verified_sig = Some(sig_info),
                Err(msg) => {
                    let err = FlowError::new("BytecodeError", "R006", msg, None);
                    print_err(&err, None, args.json);
                    return ExitCode::from(EXIT_POLICY);
                }
            }
        } else if args.command == "verify" && flow::flb::has_flb_signature(&raw_bytes) {
            #[cfg(feature = "crypto")]
            match flow::flb::verify_flb_signature(&raw_bytes, None) {
                Ok(sig_info) => verified_sig = Some(sig_info),
                Err(msg) => {
                    let err = FlowError::new("BytecodeError", "R006", msg, None);
                    print_err(&err, None, args.json);
                    return ExitCode::from(EXIT_POLICY);
                }
            }
            #[cfg(not(feature = "crypto"))]
            if !args.json {
                eprintln!("Warning: bundle contains an Ed25519 FSIG trailer, but this binary lacks --features crypto (signature not cryptographically verified).");
            }
        }
        if args.command == "verify" {
            if args.strict_policy {
                if let Ok(flow::stdlib::JsonVal::Obj(obj)) = parse_json(&bundle.receipt_json) {
                    if let Some(flow::stdlib::JsonVal::Bool(false)) = obj.get("policy_ok") {
                        let err = FlowError::new(
                            "PolicyError",
                            "R006",
                            "Strict policy check failed for .flb bundle (embedded receipt reports policy_ok: false)",
                            None,
                        );
                        print_err(&err, None, args.json);
                        return ExitCode::from(EXIT_POLICY);
                    }
                }
            }
            if let Some(sig_info) = verified_sig {
                if args.json {
                    println!(
                        "{{\"ok\":true,\"signature_verified\":true,\"algorithm\":{},\"signer_pubkey\":{},\"receipt\":{}}}",
                        json_escape(&sig_info.algorithm),
                        json_escape(&sig_info.pubkey_hex),
                        bundle.receipt_json
                    );
                } else {
                    let use_color = args.color.enabled(false);
                    let badge = output::green(&output::bold("SIGNED", use_color), use_color);
                    println!("{} ({}, {}…)", badge, sig_info.algorithm, &sig_info.pubkey_hex[..16.min(sig_info.pubkey_hex.len())]);
                    println!("{}", bundle.receipt_json);
                }
                return ExitCode::from(EXIT_OK);
            }
            if !args.json && !args.quiet {
                let use_color = args.color.enabled(false);
                if flow::flb::has_flb_signature(&raw_bytes) {
                    println!("Signature: {}", output::yellow("PRESENT (unverified — rebuild with --features crypto)", use_color));
                } else {
                    println!("Signature: {}", output::dim("UNSIGNED", use_color));
                }
            }
            println!("{}", bundle.receipt_json);
            return ExitCode::from(EXIT_OK);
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
                    return ExitCode::from(EXIT_REPLAY);
                }
            }
        }
        let run_res = vm.run(&bundle.module);
        if let (Some(ref rec_path), Some(ref rec)) = (&args.record_trace, &vm.recorder) {
            if let Err(e) = rec.write_to_file(rec_path) {
                print_err(&FlowError::new("RuntimeError", "R006", e, None), None, args.json);
                return ExitCode::from(EXIT_RUNTIME);
            }
        }
        return match run_res {
            Ok(_) => ExitCode::from(EXIT_OK),
            Err(err) => {
                print_err(&err, None, args.json);
                exit_code_for_error(&err)
            }
        };
    }

    let source = match fs::read_to_string(&file_path) {
        Ok(s) => s,
        Err(_) => {
            let err = FlowError::new("IOError", "I001", format!("File not found: {}", file_path), None);
            print_err(&err, None, args.json);
            return ExitCode::from(EXIT_USAGE);
        }
    };

    if args.command == "fmt" {
        let res = (|| -> Result<String, FlowError> {
            let toks = Lexer::new(&source, &file_path).tokenize()?;
            let prog = Parser::new(toks).parse()?;
            format_source_preserving_comments(&source, &prog)
                .map_err(|msg| FlowError::new("CliError", "R006", msg, None))
        })();
        return match res {
            Ok(formatted) => {
                if args.check {
                    let src_clean = source.strip_prefix('\u{feff}').unwrap_or(&source);
                    let same = formatted.replace("\r\n", "\n") == src_clean.replace("\r\n", "\n");
                    if args.json {
                        println!("{{\"ok\":{},\"formatted\":{}}}", if same { "true" } else { "false" }, if same { "true" } else { "false" });
                    } else if !same {
                        eprintln!("Needs formatting: {} (run 'flow fmt {} --write')", file_path, file_path);
                    }
                    return if same { ExitCode::from(EXIT_OK) } else { ExitCode::from(EXIT_STATIC) };
                }
                if args.write {
                    if let Err(e) = fs::write(&file_path, &formatted) {
                        eprintln!("Failed writing {}: {}", file_path, e);
                        return ExitCode::from(EXIT_RUNTIME);
                    }
                } else {
                    print!("{}", formatted);
                }
                ExitCode::from(EXIT_OK)
            }
            Err(err) => {
                print_err(&err, Some(&source), args.json);
                exit_code_for_static_error(&err)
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
                        return exit_code_for_static_error(&err);
                    }
                }
            }
        }
        if args.write && applied > 0 {
            if let Err(e) = fs::write(&file_path, &current) {
                eprintln!("Failed writing {}: {}", file_path, e);
                return ExitCode::from(EXIT_RUNTIME);
            }
        }
        if args.json {
            println!("{{\"ok\":true,\"patches_applied\":{}}}", applied);
        } else if args.write {
            println!("Applied {} fix(es) to {}", applied, file_path);
        } else {
            print!("{}", current);
        }
        return ExitCode::from(EXIT_OK);
    }

    // Track whether execution entered the VM so contract errors get exact exit code (3 static vs 1 runtime).
    let mut in_runtime = false;
    let res = (|| -> Result<(), FlowError> {
        let program = load_program(&source, &file_path)?;
        let mut checker = TypeChecker::new();
        if let Some(cfg) = load_flow_toml(&file_path) {
            if let Some(tm) = cfg.taint_check {
                if matches!(tm.as_str(), "error" | "warn" | "off") {
                    checker.taint_mode = tm;
                }
            }
        }
        checker.check(&program)?;
        if !args.json {
            for tw in &checker.taint_warnings {
                eprintln!("Warning [T025]: {}", tw);
            }
        }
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
                    for w in flow::fuzzer::find_counterexamples(&program, &checker, 64) {
                        println!(
                            "Counterexample: {} violates {} ({})",
                            flow::fuzzer::format_failure_call(&w),
                            w.error_code,
                            w.error_message
                        );
                    }
                    for ow in flow::contracts::collect_overflow_warnings(&program) {
                        println!("Warning (line {}): {}", ow.span.line, ow.message);
                    }
                    if args.verbose {
                        for p in &checker.contract_proofs {
                            println!("  [{}] {} ({})", p.status.to_uppercase(), p.fn_name, p.kind);
                        }
                    }
                    let missing_feats = collect_missing_features(&program);
                    if !missing_feats.is_empty() {
                        println!("Hint: {}", stdlib_ext::format_feature_install_hint(&missing_feats));
                    }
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
                    .with_proven_record_invariants(&checker.proven_record_invariants)
                    .compile(&program);
                let out_file = args.out_path.clone().unwrap_or_else(|| {
                    let p = std::path::Path::new(&file_path);
                    p.with_extension("flb").to_string_lossy().to_string()
                });
                let mut flb_bytes = flow::flb::encode_flb(&module, &receipt_json, result_tid).map_err(|e| {
                    FlowError::new("BytecodeError", "R006", e, None)
                })?;
                let mut signed_pubkey: Option<String> = None;
                if let Some(ref key_path) = args.sign_key {
                    let key_hex = fs::read_to_string(key_path).map_err(|e| {
                        FlowError::new("IOError", "I001", format!("Failed reading signing key {}: {}", key_path, e), None)
                    })?;
                    flb_bytes = flow::flb::sign_flb_bytes(&flb_bytes, key_hex.trim()).map_err(|e| {
                        FlowError::new("BytecodeError", "R006", e, None)
                    })?;
                    if let Ok(b) = flow::flb::decode_flb(&flb_bytes) {
                        signed_pubkey = b.signature.map(|s| s.pubkey_hex);
                    }
                }
                fs::write(&out_file, &flb_bytes).map_err(|e| {
                    FlowError::new("BytecodeError", "R006", format!("Failed writing FLB {}: {}", out_file, e), None)
                })?;
                if args.json {
                    let sig_json = signed_pubkey.as_deref().map(json_escape).unwrap_or_else(|| "null".to_string());
                    println!("{{\"ok\":true,\"output\":{},\"signer_pubkey\":{},\"receipt\":{}}}", json_escape(&out_file), sig_json, receipt_json);
                } else if let Some(pk) = signed_pubkey {
                    println!("Built & signed {} (Ed25519 pubkey: {}…, {} proven, {} runtime)", out_file, &pk[..16.min(pk.len())], receipt.proven_count, receipt.runtime_count);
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
                    .with_proven_record_invariants(&checker.proven_record_invariants)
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
                let rec_invs = checker.record_invariants.clone();
                let cfg = load_flow_toml(&file_path);
                let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
                    .with_proofs(&checker.contract_proofs)
                    .with_proven_record_invariants(&checker.proven_record_invariants)
                    .compile(&program);
                let (policy, max_steps) = build_policy_and_steps(&args, &file_path);
                let mut out = io::stdout();
                let mut vm = FlowVM::new(policy, &mut out);
                vm.result_type_id = result_tid;
                vm.record_fields = rec_fields.clone();
                vm.record_invariants = rec_invs;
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
                in_runtime = true;
                let run_res = vm.run(&module);
                // Always flush recorded trace even if execution returned a runtime error.
                if let (Some(ref rec_path), Some(ref rec)) = (&args.record_trace, &vm.recorder) {
                    if let Err(e) = rec.write_to_file(rec_path) {
                        return Err(FlowError::new("RuntimeError", "R006", e, None));
                    }
                }
                let _ = run_res?;

                if let Some(ref target_fn) = args.fn_name {
                    let (param_types, _) = checker.fn_sigs.get(target_fn).ok_or_else(|| {
                        FlowError::new(
                            "CliError",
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
                                    "CliError",
                                    "R006",
                                    format!("Function '{}' expects {} argument(s); pass --arg=<json>", target_fn, param_types.len()),
                                    None,
                                ));
                            }
                            Vec::new()
                        }
                        Some(raw_json) => {
                            let jv = parse_json(raw_json).map_err(|e| {
                                FlowError::new("CliError", "R006", format!("Invalid --arg JSON: {}", e), None)
                            })?;
                            match jv {
                                flow::stdlib::JsonVal::Arr(items) => {
                                    let single_list_direct = param_types.len() == 1
                                        && matches!(param_types[0], FlowType::List(_))
                                        && !(items.len() == 1 && matches!(items[0], flow::stdlib::JsonVal::Arr(_)));
                                    if single_list_direct {
                                        vec![json_to_value(&flow::stdlib::JsonVal::Arr(items), &param_types[0], &rec_fields, result_tid).map_err(|e| {
                                            FlowError::new("CliError", "R006", format!("Argument type error: {}", e), None)
                                        })?]
                                    } else {
                                        if items.len() != param_types.len() {
                                            return Err(FlowError::new(
                                                "CliError",
                                                "R006",
                                                format!("Function '{}' expects {} argument(s), got {}", target_fn, param_types.len(), items.len()),
                                                None,
                                            ));
                                        }
                                        let mut conv = Vec::with_capacity(items.len());
                                        for (it, ty) in items.iter().zip(param_types.iter()) {
                                            conv.push(json_to_value(it, ty, &rec_fields, result_tid).map_err(|e| {
                                                FlowError::new("CliError", "R006", format!("Argument type error: {}", e), None)
                                            })?);
                                        }
                                        conv
                                    }
                                }
                                single => {
                                    if param_types.len() != 1 {
                                        return Err(FlowError::new(
                                            "CliError",
                                            "R006",
                                            format!("Function '{}' expects {} argument(s); pass a JSON array to --arg", target_fn, param_types.len()),
                                            None,
                                        ));
                                    }
                                    vec![json_to_value(&single, &param_types[0], &rec_fields, result_tid).map_err(|e| {
                                        FlowError::new("CliError", "R006", format!("Argument type error: {}", e), None)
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
        return if in_runtime {
            exit_code_for_error(&err)
        } else {
            exit_code_for_static_error(&err)
        };
    }
    ExitCode::from(EXIT_OK)
}
