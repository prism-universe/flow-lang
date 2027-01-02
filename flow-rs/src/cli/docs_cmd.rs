//! Offline documentation, AI agent guide, environment doctor, and shell completions.
//! Embedded directly from playground/docs/*.json so there is one source of truth and zero crates.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use flow::capabilities::builtin_capability;
use flow::config::load_flow_toml;
use flow::error::json_escape;
use flow::stdlib::{
    builtin_sig, parse_json, std_module_for_builtin, JsonVal, ALL_BUILTIN_NAMES, ALL_STD_MODULES,
};
use flow::stdlib_ext;

use super::args::CliArgs;
use super::help::{all_command_names, COMMANDS};
use super::output::{json_str_array, EXIT_OK, EXIT_RUNTIME, EXIT_USAGE};

const ERRORS_JSON: &str = include_str!("../../../playground/docs/errors.json");
const MODULES_JSON: &str = include_str!("../../../playground/docs/modules.json");

struct ErrorEntry {
    code: String,
    kind: String,
    title: String,
    why: String,
    fix: String,
    snippet: String,
}

struct ModuleEntry {
    summary: String,
    example: String,
}

fn jstr(map: &std::collections::HashMap<String, JsonVal>, key: &str) -> String {
    match map.get(key) {
        Some(JsonVal::Str(s)) => s.clone(),
        _ => String::new(),
    }
}

fn load_errors() -> Vec<ErrorEntry> {
    let Ok(JsonVal::Arr(arr)) = parse_json(ERRORS_JSON) else {
        return Vec::new();
    };
    arr.into_iter()
        .filter_map(|v| match v {
            JsonVal::Obj(m) => Some(ErrorEntry {
                code: jstr(&m, "code"),
                kind: jstr(&m, "kind"),
                title: jstr(&m, "title"),
                why: jstr(&m, "why"),
                fix: jstr(&m, "fix"),
                snippet: jstr(&m, "snippet"),
            }),
            _ => None,
        })
        .collect()
}

fn load_module_docs() -> BTreeMap<String, ModuleEntry> {
    let mut out = BTreeMap::new();
    let Ok(JsonVal::Obj(obj)) = parse_json(MODULES_JSON) else {
        return out;
    };
    for (k, v) in obj {
        if let JsonVal::Obj(m) = v {
            out.insert(
                k,
                ModuleEntry {
                    summary: jstr(&m, "summary"),
                    example: jstr(&m, "example"),
                },
            );
        }
    }
    out
}

fn required_feature(module: &str, builtin: Option<&str>) -> Option<&'static str> {
    if matches!(builtin, Some("ai_complete" | "ai_json")) {
        return Some("ai");
    }
    if matches!(builtin, Some("cosine_similarity")) {
        return None;
    }
    match module {
        "std/http" => Some("http"),
        "std/regex" => Some("regex"),
        "std/sqlite" => Some("sqlite"),
        "std/wasm" => Some("wasm"),
        "std/ai" => Some("ai"),
        _ => None,
    }
}

fn feature_enabled(feat: Option<&'static str>, enabled: &[String]) -> bool {
    match feat {
        None => true,
        Some(f) => enabled.iter().any(|s| s == f),
    }
}

fn format_sig(name: &str) -> String {
    match builtin_sig(name) {
        Some(sig) => {
            let ps: Vec<String> = sig.params.iter().map(|p| p.to_string()).collect();
            format!("({}) -> {}", ps.join(", "), sig.ret)
        }
        None => "(unknown)".to_string(),
    }
}

const GOTCHAS: &[&str] = &[
    "No semicolons, no null, no exceptions, no for/while loops, no mut/reassignment (only let shadowing).",
    "No implicit Int <-> Float coercion (1 + 2.0 is T002). Write explicit float literals like 2.0.",
    "Omitting -> T on fn defaults to Unit (returning a value without -> T fails with T002).",
    "Empty list literals need an annotation: let xs: List<Int> = [] (otherwise T008).",
    "Top-level statements and require/ensure expressions cannot use '?' (T013).",
    "'?' binds tighter than '|>' — wrap pipelines before propagating: (\" 42 \" |> trim() |> to_int())?.",
    "Bare polymorphic builtins cannot be passed as callbacks (xs |> map(str) fails with T006) — wrap: |x| => str(x).",
    "Standalone lambdas require parameter types (T010): let f = |x: Int| => x + 1.",
    "Chained comparisons (0 <= x <= 10) fail with P004 — write 0 <= x && x <= 10.",
    "Single-branch 'if cond { expr }' without 'else' must return Unit (T009).",
    "Records ('type') are NOT generic in this version (T003). Use generic 'enum' for parametric types.",
    "Unit is a type name only; the runtime value is () (bare Unit fails with T007).",
    "Runtime 'ensure' clauses disable TailCall optimization; deep recursion can hit R005 (max_call_depth = 1000).",
    "abs_int(i64::MIN) and i64::MIN / -1 raise R001 instead of wrapping.",
    "extern 'cmd:...' runs after env_clear() — pass --allow-env=KEY for any env var a worker needs.",
];

pub fn build_guide_markdown(mode: &str) -> String {
    let enabled = stdlib_ext::enabled_features();
    let variant = if enabled.is_empty() { "slim" } else { "full/custom" };
    let mut active_mods: Vec<String> = Vec::new();
    let mut disabled_mods: Vec<String> = Vec::new();
    for &m in ALL_STD_MODULES {
        let feat = required_feature(m, None);
        if feature_enabled(feat, &enabled) {
            active_mods.push(m.to_string());
        } else if m == "std/ai" {
            active_mods.push("std/ai (cosine_similarity only)".to_string());
            disabled_mods.push("std/ai LLM calls ai_complete/ai_json (--features ai)".to_string());
        } else {
            disabled_mods.push(format!("{} (--features {})", m, feat.unwrap_or("?")));
        }
    }

    let mut out = String::new();
    if mode == "compact" {
        out.push_str(&format!(
            "# Flow {} ({}) — Quick Sheet\n\n",
            env!("CARGO_PKG_VERSION"),
            variant
        ));
        out.push_str("Syntax: no `;`, immutable `let` shadowing, `fn f(x: Int) -> Int require ... ensure ... { ... }`, `type R { a: Int }`, `enum E<T> { A(T) B }`, `match`, `Result<T, E>` + `?`, `|>` pipe, `|x| => expr`.\n");
        out.push_str(&format!("Enabled modules: {}\n", active_mods.join(", ")));
        out.push_str("Verify: `flow gate <target> --strict-policy` (exit 0=ok, 1=runtime, 2=cli, 3=static, 4=policy, 5=replay).\n");
        out.push_str("Docs: `flow doc <module|builtin>`, `flow explain <CODE>`.\n");
        return out;
    }

    out.push_str(&format!(
        "# Flow {} Agent & Developer Guide ({} binary)\n\n",
        env!("CARGO_PKG_VERSION"),
        variant
    ));
    if !enabled.is_empty() {
        out.push_str(&format!("Enabled Cargo features: `{}`\n\n", enabled.join("`, `")));
    } else {
        out.push_str("Enabled Cargo features: none (zero-dependency slim core)\n\n");
    }

    out.push_str("## Syntax Essentials\n");
    out.push_str("- Bindings & shadowing: `let x: Int = 10` (immutable; re-bind with `let x = x + 1`)\n");
    out.push_str("- Functions & contracts: `fn clamp(v: Int, lo: Int, hi: Int) -> Int require lo <= hi ensure result >= lo && result <= hi { if v < lo { lo } else if v > hi { hi } else { v } }`\n");
    out.push_str("- Records & ADTs: `type User { name: String age: Int }` and `enum Option<T> { Some(T) None }`\n");
    out.push_str("- Control flow: `if cond { a } else { b }`, exhaustive `match x { Some(v) => v None => 0 }` (nested variant patterns supported)\n");
    out.push_str("- Pipelines & lambdas: `range(1, 7) |> filter(|x| => x % 2 == 0) |> map(|x| => x * x) |> reduce(0, |a, b| => a + b)`\n");
    out.push_str("- Imports: `import \"std/map\"`, `import \"./util.fl\" as util` (no `pub` modifier; prefer `as alias`)\n");
    out.push_str("- Errors as values: `Ok(v)` / `Err(e)` / `?` (inside `Result`-returning functions only)\n");
    out.push_str("- Tests: top-level `test \"name\" { assert_eq(1 + 1, 2, \"math\") }` (run with `flow test`)\n\n");

    out.push_str("## Real Gotchas (Avoid Common Errors)\n");
    for g in GOTCHAS {
        out.push_str(&format!("- {}\n", g));
    }
    out.push('\n');

    out.push_str(&format!("## Modules Enabled in This Binary ({})\n", active_mods.len()));
    out.push_str(&format!("- Core globals (no import): `print`, `str`, `len`, `len_str`, `range`, `push`, `concat`, `map`, `filter`, `reduce`, `assert`\n"));
    out.push_str(&format!("- Available: `{}`\n", active_mods.join("`, `")));
    if !disabled_mods.is_empty() {
        out.push_str(&format!(
            "- NOT compiled into this slim binary (do NOT call without flow-full): {}\n",
            disabled_mods.join(", ")
        ));
    }
    out.push('\n');

    if mode == "ai" {
        out.push_str("## Verification Loop & Exit Codes\n");
        out.push_str("1. Write/edit `.fl` files.\n");
        out.push_str("2. Run `flow gate <target> --strict-policy --json` (runs `fmt --check` -> `check` -> `verify` -> `test`).\n");
        out.push_str("3. On static errors with a `replacement` field, run `flow fix <file.fl> --write`.\n");
        out.push_str("4. Look up unknown errors/builtins offline: `flow explain <CODE>` or `flow doc <name>`.\n");
        out.push_str("5. Exit codes: `0` ok, `1` runtime/test failure, `2` CLI usage/missing file, `3` static compile/fmt error, `4` policy/.flb refusal, `5` replay mismatch (`R010`).\n");
    } else {
        out.push_str("## Useful Commands\n");
        out.push_str("- `flow gate [target] --strict-policy` — format check + type/contract check + verify + test\n");
        out.push_str("- `flow explain <CODE>` — offline error explanation & fix\n");
        out.push_str("- `flow doc [module|builtin]` — offline signatures, caps, and examples\n");
        out.push_str("- `flow doctor` — verify installation, PATH, flow.toml, and extern tools\n");
    }
    out
}

pub fn run_guide(args: &CliArgs) -> ExitCode {
    if args.json {
        let enabled = stdlib_ext::enabled_features();
        let active: Vec<String> = ALL_STD_MODULES
            .iter()
            .copied()
            .filter(|m| feature_enabled(required_feature(m, None), &enabled) || *m == "std/ai")
            .map(String::from)
            .collect();
        let disabled: Vec<String> = ALL_STD_MODULES
            .iter()
            .copied()
            .filter(|m| !feature_enabled(required_feature(m, None), &enabled) && *m != "std/ai")
            .map(String::from)
            .collect();
        let gotchas: Vec<String> = GOTCHAS.iter().map(|s| (*s).to_string()).collect();
        let feats: Vec<String> = enabled.clone();
        println!(
            "{{\"ok\":true,\"version\":{},\"variant\":{},\"enabled_features\":{},\"available_modules\":{},\"disabled_modules\":{},\"gotchas\":{},\"exit_codes\":{{\"0\":\"ok\",\"1\":\"runtime_or_test_failure\",\"2\":\"cli_usage_or_missing_file\",\"3\":\"static_error\",\"4\":\"policy_or_flb_refusal\",\"5\":\"replay_mismatch\"}}}}",
            json_escape(env!("CARGO_PKG_VERSION")),
            json_escape(if enabled.is_empty() { "slim" } else { "full" }),
            json_str_array(&feats),
            json_str_array(&active),
            json_str_array(&disabled),
            json_str_array(&gotchas),
        );
        return ExitCode::from(EXIT_OK);
    }
    print!("{}", build_guide_markdown(&args.guide_mode));
    ExitCode::from(EXIT_OK)
}

pub fn run_explain(args: &CliArgs) -> ExitCode {
    let raw_code = args.file.as_deref().unwrap_or("").trim().to_uppercase();
    let errors = load_errors();
    let Some(entry) = errors.iter().find(|e| e.code.to_uppercase() == raw_code) else {
        let codes: Vec<&str> = errors.iter().map(|e| e.code.as_str()).collect();
        if args.json {
            eprintln!(
                "{{\"ok\":false,\"error\":{}}}",
                json_escape(&format!("Unknown error code '{}'", raw_code))
            );
        } else {
            eprintln!("Unknown error code: '{}'", raw_code);
            eprintln!("Known codes: {}", codes.join(", "));
        }
        return ExitCode::from(EXIT_USAGE);
    };

    if args.json {
        println!(
            "{{\"ok\":true,\"code\":{},\"kind\":{},\"title\":{},\"why\":{},\"fix\":{},\"snippet\":{}}}",
            json_escape(&entry.code),
            json_escape(&entry.kind),
            json_escape(&entry.title),
            json_escape(&entry.why),
            json_escape(&entry.fix),
            json_escape(&entry.snippet),
        );
    } else {
        println!("{} [{}] — {}", entry.code, entry.kind, entry.title);
        println!("\nWhy:\n  {}", entry.why);
        println!("\nFix:\n  {}", entry.fix);
        if !entry.snippet.is_empty() {
            println!("\nMinimal reproducer:");
            for line in entry.snippet.lines() {
                println!("  {}", line);
            }
        }
    }
    ExitCode::from(EXIT_OK)
}

pub fn run_doc(args: &CliArgs) -> ExitCode {
    let enabled = stdlib_ext::enabled_features();
    let mod_docs = load_module_docs();
    let target = args.file.as_deref().map(str::trim).filter(|s| !s.is_empty());

    let Some(q) = target else {
        if args.json {
            let mut items = Vec::new();
            for &m in std::iter::once(&"core").chain(ALL_STD_MODULES.iter()) {
                let feat = required_feature(m, None);
                let avail = feature_enabled(feat, &enabled) || m == "std/ai";
                let summary = mod_docs.get(m).map(|d| d.summary.as_str()).unwrap_or("");
                items.push(format!(
                    "{{\"id\":{},\"available\":{},\"feature\":{},\"summary\":{}}}",
                    json_escape(m),
                    if avail { "true" } else { "false" },
                    feat.map(json_escape).unwrap_or_else(|| "null".to_string()),
                    json_escape(summary),
                ));
            }
            println!("{{\"ok\":true,\"modules\":[{}]}}", items.join(","));
        } else {
            println!("Flow {} stdlib modules ({}):", env!("CARGO_PKG_VERSION"), if enabled.is_empty() { "slim" } else { "full/custom" });
            for &m in std::iter::once(&"core").chain(ALL_STD_MODULES.iter()) {
                let feat = required_feature(m, None);
                let status = if feature_enabled(feat, &enabled) {
                    "ok".to_string()
                } else if m == "std/ai" {
                    "partial (cosine_similarity only)".to_string()
                } else {
                    format!("--features {}", feat.unwrap_or("?"))
                };
                let summary = mod_docs.get(m).map(|d| d.summary.as_str()).unwrap_or("");
                println!("  {:<13} [{:<10}] {}", m, status, summary);
            }
            println!("\nRun 'flow doc <module>' or 'flow doc <builtin>' for signatures and examples.");
        }
        return ExitCode::from(EXIT_OK);
    };

    // Match module first (allow omitting "std/" prefix like "map" -> "std/map").
    let norm_mod = if q == "core" || ALL_STD_MODULES.contains(&q) {
        Some(q.to_string())
    } else {
        let with_std = format!("std/{}", q);
        if ALL_STD_MODULES.contains(&with_std.as_str()) {
            Some(with_std)
        } else {
            None
        }
    };

    if let Some(mod_id) = norm_mod {
        let bis: Vec<&'static str> = ALL_BUILTIN_NAMES
            .iter()
            .copied()
            .filter(|&b| std_module_for_builtin(b).unwrap_or("core") == mod_id)
            .collect();
        let doc = mod_docs.get(&mod_id);
        let feat = required_feature(&mod_id, None);
        if args.json {
            let bi_json: Vec<String> = bis
                .iter()
                .map(|&b| {
                    let bf = required_feature(&mod_id, Some(b));
                    let cap = builtin_capability(b);
                    format!(
                        "{{\"name\":{},\"signature\":{},\"capability\":{},\"feature\":{},\"enabled\":{}}}",
                        json_escape(b),
                        json_escape(&format_sig(b)),
                        cap.map(json_escape).unwrap_or_else(|| "null".to_string()),
                        bf.map(json_escape).unwrap_or_else(|| "null".to_string()),
                        if feature_enabled(bf, &enabled) { "true" } else { "false" },
                    )
                })
                .collect();
            println!(
                "{{\"ok\":true,\"kind\":\"module\",\"id\":{},\"feature\":{},\"summary\":{},\"example\":{},\"builtins\":[{}]}}",
                json_escape(&mod_id),
                feat.map(json_escape).unwrap_or_else(|| "null".to_string()),
                json_escape(doc.map(|d| d.summary.as_str()).unwrap_or("")),
                json_escape(doc.map(|d| d.example.as_str()).unwrap_or("")),
                bi_json.join(","),
            );
        } else {
            println!("{} ({} builtins)", mod_id, bis.len());
            if let Some(d) = doc {
                println!("  {}\n", d.summary);
            }
            for &b in &bis {
                let cap = builtin_capability(b).map(|c| format!(" [cap: {}]", c)).unwrap_or_default();
                let bf = required_feature(&mod_id, Some(b));
                let flag = if feature_enabled(bf, &enabled) {
                    String::new()
                } else {
                    format!(" [--features {}]", bf.unwrap_or("?"))
                };
                println!("  {:<20} {}{}{}", b, format_sig(b), cap, flag);
            }
            if let Some(d) = doc {
                if !d.example.is_empty() {
                    println!("\nExample:");
                    for line in d.example.lines() {
                        println!("  {}", line);
                    }
                }
            }
        }
        return ExitCode::from(EXIT_OK);
    }

    // Match builtin name.
    if let Some(&bname) = ALL_BUILTIN_NAMES.iter().find(|&&b| b == q) {
        let mod_id = std_module_for_builtin(bname).unwrap_or("core");
        let sig = format_sig(bname);
        let cap = builtin_capability(bname);
        let bf = required_feature(mod_id, Some(bname));
        let is_enabled = feature_enabled(bf, &enabled);
        let imp = if mod_id == "core" {
            String::new()
        } else {
            format!("import \"{}\"", mod_id)
        };
        if args.json {
            println!(
                "{{\"ok\":true,\"kind\":\"builtin\",\"name\":{},\"module\":{},\"signature\":{},\"capability\":{},\"feature\":{},\"enabled\":{},\"import\":{}}}",
                json_escape(bname),
                json_escape(mod_id),
                json_escape(&sig),
                cap.map(json_escape).unwrap_or_else(|| "null".to_string()),
                bf.map(json_escape).unwrap_or_else(|| "null".to_string()),
                if is_enabled { "true" } else { "false" },
                json_escape(&imp),
            );
        } else {
            println!("{} {}  ({})", bname, sig, mod_id);
            if !imp.is_empty() {
                println!("  Import:     {}", imp);
            }
            println!("  Capability: {}", cap.unwrap_or("none (pure)"));
            println!(
                "  Status:     {}",
                if is_enabled {
                    "enabled in this binary".to_string()
                } else {
                    format!("disabled (requires --features {} / flow-full)", bf.unwrap_or("?"))
                }
            );
        }
        return ExitCode::from(EXIT_OK);
    }

    let mut msg = format!("No module or builtin named '{}'", q);
    let mut candidates: Vec<&str> = ALL_STD_MODULES.to_vec();
    candidates.extend(ALL_BUILTIN_NAMES.iter().copied());
    if let Some(s) = super::args::did_you_mean(q, &candidates) {
        msg.push_str(&format!(". Did you mean '{}'?", s));
    }
    if args.json {
        eprintln!("{{\"ok\":false,\"error\":{}}}", json_escape(&msg));
    } else {
        eprintln!("{}", msg);
    }
    ExitCode::from(EXIT_USAGE)
}

fn find_on_path(exe_name: &str) -> Vec<PathBuf> {
    let mut hits = Vec::new();
    let Some(path_var) = std::env::var_os("PATH") else {
        return hits;
    };
    let exts: Vec<String> = if cfg!(windows) {
        if Path::new(exe_name).extension().is_some() {
            vec![String::new()]
        } else {
            vec![".exe".to_string(), ".cmd".to_string(), ".bat".to_string(), String::new()]
        }
    } else {
        vec![String::new()]
    };
    for dir in std::env::split_paths(&path_var) {
        for ext in &exts {
            let cand = dir.join(format!("{}{}", exe_name, ext));
            if cand.is_file() && !hits.contains(&cand) {
                hits.push(cand);
            }
        }
    }
    hits
}

pub fn run_doctor(args: &CliArgs) -> ExitCode {
    let dir = args.file.as_deref().unwrap_or(".");
    let root = Path::new(dir);
    if !root.exists() {
        let msg = format!("Path not found: {}", dir);
        if args.json {
            eprintln!("{{\"ok\":false,\"error\":{}}}", json_escape(&msg));
        } else {
            eprintln!("{}", msg);
        }
        return ExitCode::from(EXIT_USAGE);
    }
    let enabled = stdlib_ext::enabled_features();
    let variant = if enabled.is_empty() { "slim" } else { "full/custom" };
    let flow_hits = find_on_path("flow");
    let toml_path = root.join("flow.toml");
    let toml_exists = toml_path.is_file();
    let toml_cfg = if toml_exists {
        load_flow_toml(&root.join("main.fl").to_string_lossy())
    } else {
        None
    };
    let lock_exists = root.join("flow.lock").is_file();

    // Scan top-level and src/ `.fl` files for called feature-gated builtins missing in this binary.
    let mut missing_feats: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut scan_dirs = vec![root.to_path_buf()];
    let src_sub = root.join("src");
    if src_sub.is_dir() {
        scan_dirs.push(src_sub);
    }
    for sd in scan_dirs {
        if let Ok(entries) = fs::read_dir(&sd) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) != Some("fl") {
                    continue;
                }
                if let Ok(src) = fs::read_to_string(&p) {
                    if let Ok(toks) = flow::lexer::Lexer::new(&src, p.to_string_lossy().into_owned()).tokenize() {
                        let names: Vec<String> = toks
                            .into_iter()
                            .filter(|t| t.kind == flow::token::TokenKind::Ident)
                            .map(|t| t.lexeme)
                            .collect();
                        for mf in stdlib_ext::missing_features_for_builtins(&names) {
                            missing_feats.insert(mf);
                        }
                    }
                }
            }
        }
    }
    let missing_feat_vec: Vec<String> = missing_feats.into_iter().collect();

    let mut extern_checks: Vec<(String, bool)> = Vec::new();
    if let Some(ref cfg) = toml_cfg {
        for (name, ext) in &cfg.externs {
            if let Some(prog) = ext.cmd.first() {
                let ok = Path::new(prog).is_file() || !find_on_path(prog).is_empty();
                extern_checks.push((format!("{}: {}", name, prog), ok));
            }
        }
    }

    let mut warnings: Vec<String> = Vec::new();
    if flow_hits.len() > 1 {
        warnings.push(format!(
            "Multiple 'flow' binaries found on PATH ({}) — check shadowing",
            flow_hits.len()
        ));
    }
    if toml_exists && toml_cfg.is_none() {
        warnings.push("flow.toml exists but could not be parsed".to_string());
    }
    for (desc, ok) in &extern_checks {
        if !ok {
            warnings.push(format!("Missing extern executable ({})", desc));
        }
    }
    if !missing_feat_vec.is_empty() {
        warnings.push(stdlib_ext::format_feature_install_hint(&missing_feat_vec));
    }

    if args.json {
        let feats: Vec<String> = enabled.clone();
        let hits: Vec<String> = flow_hits.iter().map(|p| p.display().to_string()).collect();
        let exts: Vec<String> = extern_checks
            .iter()
            .map(|(d, ok)| format!("{{\"target\":{},\"found\":{}}}", json_escape(d), if *ok { "true" } else { "false" }))
            .collect();
        println!(
            "{{\"ok\":{},\"version\":{},\"variant\":{},\"enabled_features\":{},\"missing_features\":{},\"path_binaries\":{},\"flow_toml_present\":{},\"flow_toml_valid\":{},\"flow_lock_present\":{},\"extern_checks\":[{}],\"warnings\":{}}}",
            if warnings.is_empty() { "true" } else { "false" },
            json_escape(env!("CARGO_PKG_VERSION")),
            json_escape(variant),
            json_str_array(&feats),
            json_str_array(&missing_feat_vec),
            json_str_array(&hits),
            if toml_exists { "true" } else { "false" },
            if !toml_exists || toml_cfg.is_some() { "true" } else { "false" },
            if lock_exists { "true" } else { "false" },
            exts.join(","),
            json_str_array(&warnings),
        );
    } else {
        println!("Flow Doctor ({} · {})", env!("CARGO_PKG_VERSION"), variant);
        println!(
            "  Features:   {}",
            if enabled.is_empty() { "none (zero-dep slim)".to_string() } else { enabled.join(", ") }
        );
        println!(
            "  On PATH:    {}",
            if flow_hits.is_empty() {
                "not found on PATH".to_string()
            } else {
                flow_hits.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ")
            }
        );
        println!(
            "  flow.toml:  {}",
            if !toml_exists {
                "none in target dir"
            } else if toml_cfg.is_some() {
                "valid"
            } else {
                "INVALID"
            }
        );
        println!("  flow.lock:  {}", if lock_exists { "present" } else { "none" });
        if !missing_feat_vec.is_empty() {
            println!("  Missing:    {}", missing_feat_vec.join(", "));
        }
        for (desc, ok) in &extern_checks {
            println!("  extern:     {} ({})", desc, if *ok { "found" } else { "MISSING" });
        }
        if !warnings.is_empty() {
            println!("\nWarnings:");
            for w in &warnings {
                println!("  ! {}", w);
            }
        } else {
            println!("\nAll checks passed.");
        }
    }
    if fs::metadata(root).is_err() {
        return ExitCode::from(EXIT_USAGE);
    }
    if warnings.is_empty() {
        ExitCode::from(EXIT_OK)
    } else {
        ExitCode::from(EXIT_RUNTIME)
    }
}

pub fn run_completions(args: &CliArgs) -> ExitCode {
    let shell = args.file.as_deref().unwrap_or("").to_lowercase();
    let cmds = all_command_names();
    match shell.as_str() {
        "bash" => {
            println!("_flow_completions() {{");
            println!("  local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"");
            println!("  if [[ $COMP_CWORD -eq 1 ]]; then");
            println!("    COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") )", cmds.join(" "));
            println!("    return 0");
            println!("  fi");
            println!("  case \"${{COMP_WORDS[1]}}\" in");
            for spec in COMMANDS {
                let flags: Vec<String> = spec
                    .allowed_flags
                    .iter()
                    .map(|f| f.to_string())
                    .chain(std::iter::once("--help".to_string()))
                    .collect();
                println!(
                    "    {}) COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") ) ;;",
                    spec.name,
                    flags.join(" ")
                );
            }
            println!("  esac");
            println!("}}");
            println!("complete -F _flow_completions flow");
        }
        "zsh" => {
            println!("#compdef flow");
            println!("_flow() {{");
            println!("  local -a commands");
            println!("  commands=(");
            for spec in COMMANDS {
                let clean = spec.summary.replace('\'', "");
                println!("    '{}:{}'", spec.name, clean);
            }
            println!("  )");
            println!("  if (( CURRENT == 2 )); then");
            println!("    _describe 'command' commands");
            println!("  else");
            println!("    _files");
            println!("  fi");
            println!("}}");
            println!("_flow \"$@\"");
        }
        "fish" => {
            for spec in COMMANDS {
                let clean = spec.summary.replace('\'', "");
                println!(
                    "complete -c flow -f -n '__fish_use_subcommand' -a '{}' -d '{}'",
                    spec.name, clean
                );
                for &f in spec.allowed_flags {
                    let lname = f.trim_start_matches("--").trim_end_matches('=');
                    println!(
                        "complete -c flow -n '__fish_seen_subcommand_from {}' -l '{}'",
                        spec.name, lname
                    );
                }
            }
        }
        "powershell" => {
            let quoted: Vec<String> = cmds.iter().map(|c| format!("'{}'", c)).collect();
            println!("Register-ArgumentCompleter -Native -CommandName flow -ScriptBlock {{");
            println!("  param($wordToComplete, $commandAst, $cursorPosition)");
            println!("  $elements = $commandAst.CommandElements");
            println!("  if ($elements.Count -le 2) {{");
            println!(
                "    @({}) | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }}",
                quoted.join(", ")
            );
            println!("  }}");
            println!("}}");
        }
        other => {
            eprintln!("Unknown shell '{}' (use powershell, bash, zsh, or fish)", other);
            return ExitCode::from(EXIT_USAGE);
        }
    }
    ExitCode::from(EXIT_OK)
}
