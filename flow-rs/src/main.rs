//! Flow v0.6 CLI binary (zero external dependencies by default, deny-by-default sandbox).

use std::fs;
use std::io::{self, BufRead, Write};
use std::process::ExitCode;
use std::time::Instant;

use flow::ast::{Program, TopItem};
use flow::bytecode::disassemble;
use flow::capabilities::{collect_capability_details, CapabilityPolicy};
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::config::{init_project, load_flow_toml};
use flow::error::{json_escape, FlowError};
use flow::fmt::format_program;
use flow::interop::ExternAdapterSpec;
use flow::lexer::Lexer;
use flow::loader::load_program;
use flow::lsp::run_lsp_server;
use flow::parser::Parser;
use flow::pkg::add_package;
use flow::stdlib_ext;
use flow::vm::{FlowVM, Value};

struct CliArgs {
    command: String,
    file: Option<String>,
    json: bool,
    write: bool,
    trust: bool,
    allow_all: bool,
    no_fs: bool,
    max_steps: Option<u64>,
    allow_read: Vec<String>,
    allow_write: Vec<String>,
    allow_net: Vec<String>,
    allow_env: Vec<String>,
    allow_ffi: Vec<String>,
    allow_db: Vec<String>,
    allow_wasm: Vec<String>,
}

fn format_version() -> String {
    let feats = stdlib_ext::enabled_features();
    if feats.is_empty() {
        format!("flow {}", env!("CARGO_PKG_VERSION"))
    } else {
        format!("flow {} (features: {})", env!("CARGO_PKG_VERSION"), feats.join(","))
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
    if matches!(raw[0].as_str(), "--help" | "-h" | "help") {
        println!("flow {} — statically typed, contract-verified, sandboxed ADT language", env!("CARGO_PKG_VERSION"));
        println!("Usage: flow <run|check|verify|fix|inspect|dis|fmt|init|test|repl|lsp|add> [file.fl] [flags]");
        std::process::exit(0);
    }
    let command = raw[0].clone();
    if !matches!(command.as_str(), "run" | "check" | "verify" | "fix" | "inspect" | "dis" | "fmt" | "init" | "test" | "repl" | "lsp" | "add") {
        return Err(format!("Unknown command: {}", command));
    }
    let mut file = None;
    let mut json = false;
    let mut write = false;
    let mut trust = false;
    let mut allow_all = false;
    let mut no_fs = false;
    let mut max_steps: Option<u64> = None;
    let mut allow_read = Vec::new();
    let mut allow_write = Vec::new();
    let mut allow_net = Vec::new();
    let mut allow_env = Vec::new();
    let mut allow_ffi = Vec::new();
    let mut allow_db = Vec::new();
    let mut allow_wasm = Vec::new();

    for arg in &raw[1..] {
        if arg == "--json" {
            json = true;
        } else if arg == "--write" {
            write = true;
        } else if arg == "--trust" {
            trust = true;
        } else if arg == "--allow-all" {
            allow_all = true;
        } else if arg == "--no-fs" {
            no_fs = true;
        } else if let Some(v) = arg.strip_prefix("--max-steps=") {
            max_steps = Some(v.parse::<u64>().map_err(|_| format!("Invalid --max-steps value: {}", v))?);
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

    if !matches!(command.as_str(), "init" | "repl" | "lsp") && file.is_none() {
        return Err(format!("Command '{}' requires a file path", command));
    }

    Ok(CliArgs {
        command,
        file,
        json,
        write,
        trust,
        allow_all,
        no_fs,
        max_steps,
        allow_read,
        allow_write,
        allow_net,
        allow_env,
        allow_ffi,
        allow_db,
        allow_wasm,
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
                fns_json.push(format!(
                    "{{\"name\":{},\"params\":[{}],\"return_type\":{},\"contracts\":{}}}",
                    json_escape(&f.name),
                    ps.join(","),
                    json_escape(&ret.to_string()),
                    json_str_array(&cs)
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
    println!("Flow v0.5 REPL (type 'exit' to quit)");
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
            let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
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

fn build_verify_json(script_path: &str, program: &Program, checker: &TypeChecker) -> String {
    let (caps, ffi) = collect_capability_details(program);
    let proven_count = checker.contract_proofs.iter().filter(|p| p.status == "proven").count();
    let runtime_count = checker.contract_proofs.iter().filter(|p| p.status == "runtime").count();

    let mut allowed_caps = Vec::new();
    if let Some(cfg) = load_flow_toml(script_path) {
        if !cfg.allow_read.is_empty() { allowed_caps.push("fs.read".to_string()); }
        if !cfg.allow_write.is_empty() { allowed_caps.push("fs.write".to_string()); }
        if !cfg.allow_net.is_empty() { allowed_caps.push("net.http".to_string()); }
        if !cfg.allow_env.is_empty() { allowed_caps.push("env.read".to_string()); }
        if !cfg.allow_ffi.is_empty() { allowed_caps.push("ffi.call".to_string()); }
        if !cfg.allow_db.is_empty() { allowed_caps.push("db.sqlite".to_string()); }
        if !cfg.allow_wasm.is_empty() { allowed_caps.push("wasm.exec".to_string()); }
    }
    allowed_caps.sort();
    let missing_caps: Vec<String> = caps.iter().filter(|c| !allowed_caps.contains(*c)).cloned().collect();
    let policy_ok = missing_caps.is_empty();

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

    format!(
        "{{\"ok\":true,\"policy_ok\":{},\"required_capabilities\":{},\"allowed_capabilities\":{},\"missing_capabilities\":{},\"required_ffi\":{},\"contracts\":{{\"proven\":{},\"runtime\":{},\"proofs\":[{}]}}}}",
        if policy_ok { "true" } else { "false" },
        json_str_array(&caps),
        json_str_array(&allowed_caps),
        json_str_array(&missing_caps),
        json_str_array(&ffi),
        proven_count,
        runtime_count,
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
                if args.json {
                    println!("{}", build_verify_json(&file_path, &program, &checker));
                } else {
                    let proven = checker.contract_proofs.iter().filter(|p| p.status == "proven").count();
                    let runtime = checker.contract_proofs.iter().filter(|p| p.status == "runtime").count();
                    let (caps, _) = collect_capability_details(&program);
                    println!("OK: {} contract(s) proven, {} runtime, capabilities: {:?}", proven, runtime, caps);
                }
            }
            "inspect" => {
                println!("{}", build_inspect_json(&program, &checker));
            }
            "dis" => {
                let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
                    .with_proofs(&checker.contract_proofs)
                    .compile(&program);
                println!("{}", disassemble(&module.main_code, 0));
            }
            "run" => {
                let result_tid = compute_result_tid(&checker);
                let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
                    .with_proofs(&checker.contract_proofs)
                    .compile(&program);
                let (policy, max_steps) = build_policy_and_steps(&args, &file_path);
                let mut out = io::stdout();
                let mut vm = FlowVM::new(policy, &mut out);
                vm.result_type_id = result_tid;
                for (name, spec) in checker.extern_specs {
                    vm.extern_specs.insert(
                        name,
                        ExternAdapterSpec {
                            name: spec.name,
                            binding: spec.binding,
                            param_types: spec.param_types,
                            ret_type: spec.ret_type,
                        },
                    );
                }
                if let Some(steps) = max_steps {
                    vm.set_max_steps(steps);
                }
                let _ = vm.run(&module)?;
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
