//! Typed CLI argument parser with per-command validation and Levenshtein suggestions.

use super::help::{
    all_command_names, all_known_flags, find_command, format_command_help, format_top_help,
    CommandSpec,
};
use super::output::ColorMode;

#[derive(Debug)]
pub struct CliArgs {
    pub command: String,
    pub file: Option<String>,
    pub json: bool,
    pub write: bool,
    pub check: bool,
    pub trust: bool,
    pub strict_policy: bool,
    pub strict_fmt: bool,
    pub allow_all: bool,
    pub no_fs: bool,
    pub max_steps: Option<u64>,
    pub max_mem_mb: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub record_trace: Option<String>,
    pub replay_trace: Option<String>,
    pub allow_read: Vec<String>,
    pub allow_write: Vec<String>,
    pub allow_net: Vec<String>,
    pub allow_env: Vec<String>,
    pub allow_ffi: Vec<String>,
    pub allow_db: Vec<String>,
    pub allow_wasm: Vec<String>,
    pub fn_name: Option<String>,
    pub fn_arg_json: Option<String>,
    pub bind_format: Option<String>,
    pub from_py: Option<String>,
    pub from_dts: Option<String>,
    pub out_path: Option<String>,
    pub template: Option<String>,
    pub agent: bool,
    pub filter: Option<String>,
    pub changed: bool,
    pub fuzz: bool,
    pub fuzz_iters: usize,
    pub seed: u64,
    pub virtual_env: bool,
    pub update_snapshots: bool,
    pub bench_iters: usize,
    pub serve_host: String,
    pub serve_port: u16,
    pub max_conns: usize,
    pub serve_workers: usize,
    pub max_body_bytes: usize,
    pub header_timeout_ms: u64,
    pub body_timeout_ms: u64,
    pub rate_limit_rps: Option<u32>,
    pub keep_alive: bool,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    pub ws_fn: Option<String>,
    pub sign_key: Option<String>,
    pub pubkey: Option<String>,
    pub record_failures: Option<String>,
    pub body_override: Option<String>,
    pub extra_target: Option<String>,
    pub watch_mode: Option<String>,
    pub guide_mode: String,
    pub update_variant: Option<String>,
    pub dry_run: bool,
    pub quiet: bool,
    pub verbose: bool,
    pub color: ColorMode,
}

pub enum ParseOutcome {
    Run(CliArgs),
    ExitOk(String),
}

pub fn levenshtein(a: &str, b: &str) -> usize {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    if ac.is_empty() {
        return bc.len();
    }
    if bc.is_empty() {
        return ac.len();
    }
    let mut prev: Vec<usize> = (0..=bc.len()).collect();
    let mut curr = vec![0usize; bc.len() + 1];
    for (i, &ca) in ac.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in bc.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            curr[j + 1] = (prev[j + 1] + 1)
                .min(curr[j] + 1)
                .min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[bc.len()]
}

pub fn did_you_mean<'a>(input: &str, candidates: &[&'a str]) -> Option<&'a str> {
    let clean = input.split('=').next().unwrap_or(input);
    let max_dist = if clean.len() <= 4 { 2 } else { 3 };
    let mut best: Option<(&'a str, usize)> = None;
    for &cand in candidates {
        let cand_clean = cand.trim_end_matches('=');
        let d = levenshtein(clean, cand_clean);
        if d > 0 && d <= max_dist && best.map_or(true, |(_, bd)| d < bd) {
            best = Some((cand_clean, d));
        }
    }
    best.map(|(s, _)| s)
}

fn flag_allowed(spec: &CommandSpec, flag_raw: &str) -> bool {
    if matches!(flag_raw, "--help" | "-h" | "--quiet" | "-q" | "--verbose" | "-v") {
        return true;
    }
    let key = flag_raw.split('=').next().unwrap_or(flag_raw);
    for &allowed in spec.allowed_flags {
        if allowed.ends_with('=') {
            if flag_raw.starts_with(allowed) || key == allowed.trim_end_matches('=') {
                return true;
            }
        } else if flag_raw == allowed {
            return true;
        }
    }
    false
}

fn detect_help_color(raw: &[String]) -> bool {
    for a in raw {
        if a == "--color=always" { return true; }
        if a == "--color=never" { return false; }
    }
    ColorMode::Auto.enabled(false)
}

pub fn parse_args(raw: &[String], version_line: &str) -> Result<ParseOutcome, String> {
    if raw.is_empty() {
        return Err(format_top_help(version_line));
    }
    let first = raw[0].as_str();
    let help_color = detect_help_color(raw);
    if matches!(first, "--help" | "-h" | "help") {
        if let Some(sub) = raw.get(1).filter(|s| !s.starts_with('-')) {
            if let Some(spec) = find_command(sub) {
                return Ok(ParseOutcome::ExitOk(super::help::format_command_help_colored(spec, help_color)));
            }
            let names = all_command_names();
            let mut msg = format!("Unknown command: '{}'", sub);
            if let Some(s) = did_you_mean(sub, &names) {
                msg.push_str(&format!(". Did you mean '{}'?", s));
            }
            return Err(msg);
        }
        return Ok(ParseOutcome::ExitOk(super::help::format_top_help_colored(version_line, help_color)));
    }
    if matches!(first, "--version" | "-V" | "version") {
        return Ok(ParseOutcome::ExitOk(format!("{}\n", version_line)));
    }

    let Some(spec) = find_command(first) else {
        let names = all_command_names();
        let mut msg = format!("Unknown command: '{}'", first);
        if let Some(s) = did_you_mean(first, &names) {
            msg.push_str(&format!(". Did you mean '{}'?", s));
        }
        msg.push_str("\nRun 'flow --help' to list all commands.");
        return Err(msg);
    };

    // Per-subcommand --help / -h before flag parsing.
    if raw[1..].iter().any(|a| matches!(a.as_str(), "--help" | "-h")) {
        return Ok(ParseOutcome::ExitOk(format_command_help(spec)));
    }

    let command = spec.name.to_string();
    let mut file = None;
    let mut json = false;
    let mut write = false;
    let mut check = false;
    let mut trust = false;
    let mut strict_policy = false;
    let mut strict_fmt = false;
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
    let mut from_py: Option<String> = None;
    let mut from_dts: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut template: Option<String> = None;
    let mut agent = false;
    let mut filter: Option<String> = None;
    let mut changed = false;
    let mut fuzz = false;
    let mut fuzz_iters: usize = 100;
    let mut seed: u64 = 42;
    let mut virtual_env = false;
    let mut update_snapshots = false;
    let mut bench_iters: usize = 50;
    let mut serve_host = "127.0.0.1".to_string();
    let mut serve_port: u16 = 8080;
    let mut max_conns: usize = 32;
    let mut serve_workers: usize = 0;
    let mut max_body_bytes: usize = 1024 * 1024;
    let mut header_timeout_ms: u64 = 5_000;
    let mut body_timeout_ms: u64 = 15_000;
    let mut rate_limit_rps: Option<u32> = None;
    let mut keep_alive = true;
    let mut tls_cert: Option<String> = None;
    let mut tls_key: Option<String> = None;
    let mut ws_fn: Option<String> = None;
    let mut sign_key: Option<String> = None;
    let mut pubkey: Option<String> = None;
    let mut record_failures: Option<String> = None;
    let mut body_override: Option<String> = None;
    let mut extra_target: Option<String> = None;
    let mut watch_mode: Option<String> = None;
    let mut guide_mode = "full".to_string();
    let mut update_variant: Option<String> = None;
    let mut dry_run = false;
    let mut quiet = false;
    let mut verbose = false;
    let mut color = ColorMode::Auto;

    let mut idx = 1usize;
    while idx < raw.len() {
        let owned_combined: String;
        let arg: &String = if raw[idx].starts_with("--")
            && !raw[idx].contains('=')
            && spec.allowed_flags.iter().any(|f| f.ends_with('=') && f.trim_end_matches('=') == raw[idx].as_str())
        {
            if idx + 1 >= raw.len() || raw[idx + 1].is_empty() {
                return Err(format!("Missing value for flag '{}' (use {}=<value> or {} <value>)", raw[idx], raw[idx], raw[idx]));
            }
            owned_combined = format!("{}={}", raw[idx], raw[idx + 1]);
            idx += 1;
            &owned_combined
        } else {
            &raw[idx]
        };
        idx += 1;

        if arg.starts_with('-') && arg != "-" {
            if !flag_allowed(spec, arg) {
                let candidates = all_known_flags(spec);
                let mut msg = format!("Unknown flag '{}' for 'flow {}'", arg, command);
                if let Some(s) = did_you_mean(arg, &candidates) {
                    msg.push_str(&format!(". Did you mean '{}'?", s));
                }
                msg.push_str(&format!("\nRun 'flow {} --help' for valid flags.", command));
                return Err(msg);
            }
        }

        if arg == "--json" {
            json = true;
        } else if arg == "--quiet" || arg == "-q" {
            quiet = true;
        } else if arg == "--verbose" || arg == "-v" {
            verbose = true;
        } else if arg == "--write" {
            write = true;
        } else if arg == "--check" {
            if command == "watch" {
                watch_mode = Some("check".to_string());
            } else {
                check = true;
            }
        } else if arg == "--trust" {
            trust = true;
        } else if arg == "--strict-policy" {
            strict_policy = true;
        } else if arg == "--strict-fmt" {
            strict_fmt = true;
        } else if arg == "--allow-all" {
            allow_all = true;
        } else if arg == "--no-fs" {
            no_fs = true;
        } else if arg == "--agent" {
            agent = true;
        } else if arg == "--changed" {
            changed = true;
        } else if arg == "--fuzz" {
            fuzz = true;
        } else if arg == "--virtual-env" {
            virtual_env = true;
        } else if arg == "--update-snapshots" {
            update_snapshots = true;
        } else if let Some(v) = arg.strip_prefix("--fuzz-iters=") {
            fuzz_iters = v.parse::<usize>().ok().filter(|&n| n > 0).ok_or_else(|| format!("Invalid --fuzz-iters value: {}", v))?;
        } else if let Some(v) = arg.strip_prefix("--seed=") {
            seed = v.parse::<u64>().map_err(|_| format!("Invalid --seed value: {}", v))?;
        } else if let Some(v) = arg.strip_prefix("--iters=") {
            bench_iters = v.parse::<usize>().ok().filter(|&n| n > 0).ok_or_else(|| format!("Invalid --iters value: {}", v))?;
        } else if let Some(v) = arg.strip_prefix("--host=") {
            serve_host = v.to_string();
        } else if let Some(v) = arg.strip_prefix("--port=") {
            serve_port = v.parse::<u16>().map_err(|_| format!("Invalid --port value: {}", v))?;
        } else if let Some(v) = arg.strip_prefix("--max-conns=") {
            max_conns = v.parse::<usize>().ok().filter(|&n| n > 0).ok_or_else(|| format!("Invalid --max-conns value: {}", v))?;
        } else if let Some(v) = arg.strip_prefix("--workers=") {
            serve_workers = v.parse::<usize>().ok().filter(|&n| n > 0).ok_or_else(|| format!("Invalid --workers value: {}", v))?;
        } else if let Some(v) = arg.strip_prefix("--max-body-bytes=") {
            max_body_bytes = v.parse::<usize>().ok().filter(|&n| n > 0).ok_or_else(|| format!("Invalid --max-body-bytes value: {}", v))?;
        } else if let Some(v) = arg.strip_prefix("--header-timeout-ms=") {
            header_timeout_ms = v.parse::<u64>().ok().filter(|&n| n > 0).ok_or_else(|| format!("Invalid --header-timeout-ms value: {}", v))?;
        } else if let Some(v) = arg.strip_prefix("--body-timeout-ms=") {
            body_timeout_ms = v.parse::<u64>().ok().filter(|&n| n > 0).ok_or_else(|| format!("Invalid --body-timeout-ms value: {}", v))?;
        } else if let Some(v) = arg.strip_prefix("--rate-limit=") {
            rate_limit_rps = Some(v.parse::<u32>().ok().filter(|&n| n > 0).ok_or_else(|| format!("Invalid --rate-limit value: {}", v))?);
        } else if arg == "--no-keep-alive" {
            keep_alive = false;
        } else if let Some(v) = arg.strip_prefix("--tls-cert=") {
            tls_cert = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--tls-key=") {
            tls_key = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--ws-fn=") {
            ws_fn = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--sign=") {
            sign_key = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--pubkey=") {
            pubkey = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--record-failures=") {
            record_failures = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--body=") {
            body_override = Some(v.to_string());
        } else if arg == "--dry-run" {
            dry_run = true;
        } else if arg == "--slim" {
            update_variant = Some("slim".to_string());
        } else if arg == "--full" {
            update_variant = Some("full".to_string());
        } else if arg == "--ai" {
            guide_mode = "ai".to_string();
        } else if arg == "--compact" {
            guide_mode = "compact".to_string();
        } else if arg == "--run" {
            watch_mode = Some("run".to_string());
        } else if arg == "--test" {
            watch_mode = Some("test".to_string());
        } else if arg == "--verify" {
            watch_mode = Some("verify".to_string());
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
        } else if let Some(v) = arg.strip_prefix("--from-py=") {
            from_py = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--from-dts=") {
            from_dts = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--out=") {
            out_path = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--template=") {
            if !matches!(v, "cli" | "pipeline" | "worker" | "api" | "webhook" | "edge-proxy") {
                return Err(format!("Unknown --template '{}' (use cli, pipeline, worker, api, webhook, or edge-proxy)", v));
            }
            template = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--filter=") {
            filter = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--color=") {
            color = ColorMode::parse(v)?;
        } else if arg == "--stdio" {
            // Compatibility flag for LSP clients.
        } else if arg.starts_with("--") {
            return Err(format!("Missing value for flag '{}' (use {}=<value>)", arg, arg));
        } else if file.is_none() {
            file = Some(arg.clone());
        } else if (command == "deps" || command == "trace" || command == "replay-http") && extra_target.is_none() {
            extra_target = Some(arg.clone());
        } else {
            return Err(format!("Unexpected argument: '{}'\nUsage: {}", arg, spec.usage));
        }
    }

    if record_trace.as_deref() == Some("")
        || replay_trace.as_deref() == Some("")
        || fn_name.as_deref() == Some("")
        || fn_arg_json.as_deref() == Some("")
        || out_path.as_deref() == Some("")
    {
        return Err("Flag value cannot be empty (e.g. --out=app.flb, --fn=main)".to_string());
    }
    if record_trace.is_some() && replay_trace.is_some() {
        return Err("Cannot pass both --record and --replay simultaneously".to_string());
    }
    if write && check && command == "fmt" {
        return Err("Cannot pass both --write and --check to 'flow fmt'".to_string());
    }
    if from_py.is_some() && from_dts.is_some() {
        return Err("Cannot pass both --from-py and --from-dts simultaneously".to_string());
    }
    if command == "bind" && file.is_none() && from_py.is_none() && from_dts.is_none() {
        return Err(format!("Command 'flow bind' requires <file.fl>, --from-py=<file.py>, or --from-dts=<file.d.ts>.\nUsage: {}", spec.usage));
    }
    if spec.requires_target && file.is_none() {
        return Err(format!("Command 'flow {}' requires an argument.\nUsage: {}", command, spec.usage));
    }

    Ok(ParseOutcome::Run(CliArgs {
        command,
        file,
        json,
        write,
        check,
        trust,
        strict_policy,
        strict_fmt,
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
        from_py,
        from_dts,
        out_path,
        template,
        agent,
        filter,
        changed,
        fuzz,
        fuzz_iters,
        seed,
        virtual_env,
        update_snapshots,
        bench_iters,
        serve_host,
        serve_port,
        max_conns,
        serve_workers,
        max_body_bytes,
        header_timeout_ms,
        body_timeout_ms,
        rate_limit_rps,
        keep_alive,
        tls_cert,
        tls_key,
        ws_fn,
        sign_key,
        pubkey,
        record_failures,
        body_override,
        extra_target,
        watch_mode,
        guide_mode,
        update_variant,
        dry_run,
        quiet,
        verbose,
        color,
    }))
}
