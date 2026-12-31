//! Dev-only documentation facts exporter for the Flow Browser Playground.
//! Keeps 100% of prose/reference metadata out of the shipping `flow.exe` binary.
//!
//! Usage:
//!   cargo run --manifest-path flow-rs/Cargo.toml --example export_docs
//!   cargo run --manifest-path flow-rs/Cargo.toml --example export_docs -- --check

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use flow::capabilities::builtin_capability;
use flow::error::json_escape;
use flow::stdlib::{builtin_sig, std_module_for_builtin, ALL_BUILTIN_NAMES, ALL_STD_MODULES};

fn module_meta(module: &str) -> (Option<&'static str>, &'static str) {
    match module {
        "std/http" => (Some("http"), "native_feature"),
        "std/regex" => (Some("regex"), "native_feature"),
        "std/sqlite" => (Some("sqlite"), "native_feature"),
        "std/wasm" => (Some("wasm"), "native_feature"),
        "std/ai" => (Some("ai"), "ok"), // cosine_similarity is pure; LLM calls overridden below
        "std/fs" | "std/env" => (None, "denied"),
        "std/uuid" => (None, "unsupported"),
        _ => (None, "ok"),
    }
}

fn builtin_meta(name: &str, module: &str) -> (Option<&'static str>, &'static str) {
    match name {
        "ai_complete" | "ai_json" => (Some("ai"), "native_feature"),
        "cosine_similarity" => (None, "ok"),
        _ => module_meta(module),
    }
}

fn format_sig(name: &str) -> (String, Vec<&'static str>) {
    let sig = builtin_sig(name).unwrap_or_else(|| panic!("missing builtin_sig for {}", name));
    let params: Vec<String> = sig.params.iter().map(|p| p.to_string()).collect();
    let formatted = format!("({}) -> {}", params.join(", "), sig.ret);
    (formatted, sig.type_params)
}

fn opt_json_str(v: Option<&str>) -> String {
    match v {
        Some(s) => json_escape(s),
        None => "null".to_string(),
    }
}

fn str_array(items: &[&'static str]) -> String {
    let inner: Vec<String> = items.iter().map(|s| json_escape(s)).collect();
    format!("[{}]", inner.join(","))
}

fn build_reference_json(root: &PathBuf) -> Result<String, String> {
    let docs_dir = root.join("playground").join("docs");
    let read_doc = |file: &str| -> Result<String, String> {
        fs::read_to_string(docs_dir.join(file))
            .map(|s| s.replace("\r\n", "\n").trim().to_string())
            .map_err(|e| format!("failed reading playground/docs/{}: {}", file, e))
    };

    let errors_raw = read_doc("errors.json")?;
    let modules_prose_raw = read_doc("modules.json")?;
    let tour_raw = read_doc("tour.json")?;
    let py_diff_raw = read_doc("python_diff.json")?;

    // Count error entries structurally by scanning top-level array object headers.
    let error_code_count = errors_raw
        .lines()
        .filter(|l| l.trim_start().starts_with("\"code\":"))
        .count();

    // Build sorted module catalog (core + ALL_STD_MODULES).
    let mut mod_entries: Vec<String> = Vec::new();
    let mut all_mods: Vec<&str> = Vec::with_capacity(ALL_STD_MODULES.len() + 1);
    all_mods.push("core");
    all_mods.extend_from_slice(ALL_STD_MODULES);

    let mut mod_caps: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for &b in ALL_BUILTIN_NAMES {
        let m = std_module_for_builtin(b).unwrap_or("core");
        if let Some(cap) = builtin_capability(b) {
            let list = mod_caps.entry(m).or_default();
            if !list.contains(&cap) {
                list.push(cap);
            }
        }
    }
    for list in mod_caps.values_mut() {
        list.sort();
    }

    for m in &all_mods {
        let (feat, wasm_status) = module_meta(m);
        let caps = mod_caps.get(m).map(|v| str_array(v)).unwrap_or_else(|| "[]".to_string());
        let mod_builtins: Vec<&str> = ALL_BUILTIN_NAMES
            .iter()
            .copied()
            .filter(|b| std_module_for_builtin(b).unwrap_or("core") == *m)
            .collect();
        mod_entries.push(format!(
            "    {{\"id\":{},\"feature\":{},\"wasm_status\":{},\"capabilities\":{},\"builtins\":{}}}",
            json_escape(m),
            opt_json_str(feat),
            json_escape(wasm_status),
            caps,
            str_array(&mod_builtins),
        ));
    }

    // Build sorted builtin catalog.
    let mut sorted_builtins: Vec<&'static str> = ALL_BUILTIN_NAMES.to_vec();
    sorted_builtins.sort();
    let mut bi_entries: Vec<String> = Vec::with_capacity(sorted_builtins.len());
    for b in sorted_builtins {
        let m = std_module_for_builtin(b).unwrap_or("core");
        let (sig, tps) = format_sig(b);
        let cap = builtin_capability(b);
        let (feat, wasm_status) = builtin_meta(b, m);
        bi_entries.push(format!(
            "    {{\"name\":{},\"module\":{},\"signature\":{},\"type_params\":{},\"capability\":{},\"feature\":{},\"wasm_status\":{}}}",
            json_escape(b),
            json_escape(m),
            json_escape(&sig),
            str_array(&tps),
            opt_json_str(cap),
            opt_json_str(feat),
            json_escape(wasm_status),
        ));
    }

    let out = format!(
        "{{\n  \"schema_version\": 1,\n  \"flow_version\": {},\n  \"generated_from\": {{\"builtins\": {}, \"modules\": {}, \"error_codes\": {}}},\n  \"modules\": [\n{}\n  ],\n  \"module_docs\": {},\n  \"builtins\": [\n{}\n  ],\n  \"errors\": {},\n  \"tour\": {},\n  \"python_diff\": {}\n}}\n",
        json_escape(env!("CARGO_PKG_VERSION")),
        ALL_BUILTIN_NAMES.len(),
        ALL_STD_MODULES.len(),
        error_code_count,
        mod_entries.join(",\n"),
        modules_prose_raw,
        bi_entries.join(",\n"),
        errors_raw,
        tour_raw,
        py_diff_raw,
    );
    Ok(out)
}

fn main() -> ExitCode {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir.parent().expect("flow-rs has parent repo root").to_path_buf();
    let out_path = root.join("playground").join("reference.json");
    let check_only = std::env::args().any(|a| a == "--check");

    let generated = match build_reference_json(&root) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("export_docs error: {}", e);
            return ExitCode::FAILURE;
        }
    };

    if check_only {
        let existing = match fs::read_to_string(&out_path) {
            Ok(s) => s.replace("\r\n", "\n"),
            Err(e) => {
                eprintln!("reference.json missing or unreadable ({}): {}", out_path.display(), e);
                return ExitCode::FAILURE;
            }
        };
        if existing != generated {
            eprintln!(
                "playground/reference.json is out of date!\nRun: cargo run --manifest-path flow-rs/Cargo.toml --example export_docs"
            );
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    if let Err(e) = fs::write(&out_path, generated.as_bytes()) {
        eprintln!("failed writing {}: {}", out_path.display(), e);
        return ExitCode::FAILURE;
    }
    println!(
        "Wrote {} ({} builtins, {} modules, {} bytes)",
        out_path.display(),
        ALL_BUILTIN_NAMES.len(),
        ALL_STD_MODULES.len(),
        generated.len()
    );
    ExitCode::SUCCESS
}
