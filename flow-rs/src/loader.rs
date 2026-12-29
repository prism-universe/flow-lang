//! Multi-file module loader for Flow v0.5 (`import "path.fl"` and `import "std/*"`).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::ast::{Program, TopItem};
use crate::error::FlowError;
use crate::lexer::Lexer;
use crate::parser::Parser;
use crate::stdlib::std_module_names;

pub fn load_program(source: &str, filename: &str) -> Result<Program, FlowError> {
    let mut loaded: HashSet<PathBuf> = HashSet::new();
    let mut visiting: HashSet<PathBuf> = HashSet::new();
    let mut std_loaded: HashSet<String> = HashSet::new();

    if filename != "<input>" {
        if let Ok(canon) = fs::canonicalize(filename) {
            visiting.insert(canon);
        }
    }

    let tokens = Lexer::new(source, filename).tokenize()?;
    let entry_prog = Parser::new(tokens).parse()?;
    let resolved = resolve_items(&entry_prog, filename, &mut loaded, &mut visiting, &mut std_loaded)?;
    Ok(Program {
        items: resolved,
        span: entry_prog.span,
    })
}

fn resolve_dir(current_file: &str) -> PathBuf {
    if current_file == "<input>" {
        return std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    }
    let p = Path::new(current_file);
    let full = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    full.parent().map(|d| d.to_path_buf()).unwrap_or_else(|| PathBuf::from("."))
}

fn resolve_items(
    prog: &Program,
    current_file: &str,
    loaded: &mut HashSet<PathBuf>,
    visiting: &mut HashSet<PathBuf>,
    std_loaded: &mut HashSet<String>,
) -> Result<Vec<TopItem>, FlowError> {
    let base_dir = resolve_dir(current_file);
    let mut out = Vec::new();
    for item in &prog.items {
        match item {
            TopItem::Import(imp) => {
                if imp.path.starts_with("std/") {
                    if std_module_names(&imp.path).is_none() {
                        return Err(FlowError::new(
                            "ImportError",
                            "M001",
                            format!("Unknown standard library module: {:?}", imp.path),
                            Some(imp.span.clone()),
                        ));
                    }
                    if std_loaded.insert(imp.path.clone()) {
                        out.push(item.clone());
                    }
                    continue;
                }
                let raw_target = base_dir.join(&imp.path);
                let target = fs::canonicalize(&raw_target).map_err(|_| {
                    FlowError::new(
                        "ImportError",
                        "M001",
                        format!("Module not found: {:?}", imp.path),
                        Some(imp.span.clone()),
                    )
                    .with_hint(format!("Looked at {}.", raw_target.display()))
                })?;
                if visiting.contains(&target) {
                    return Err(FlowError::new(
                        "ImportError",
                        "M002",
                        format!("Circular import detected involving {:?}", imp.path),
                        Some(imp.span.clone()),
                    )
                    .with_hint("Break the import cycle between these modules."));
                }
                if loaded.contains(&target) {
                    continue;
                }
                visiting.insert(target.clone());
                let res = (|| -> Result<Vec<TopItem>, FlowError> {
                    let mod_src = fs::read_to_string(&target).map_err(|e| {
                        FlowError::new("ImportError", "M001", format!("Failed reading {:?}: {}", imp.path, e), Some(imp.span.clone()))
                    })?;
                    let t_str = target.to_string_lossy().to_string();
                    let toks = Lexer::new(&mod_src, &t_str).tokenize()?;
                    let mod_prog = Parser::new(toks).parse()?;
                    resolve_items(&mod_prog, &t_str, loaded, visiting, std_loaded)
                })();
                visiting.remove(&target);
                let sub_items = res?;
                loaded.insert(target);
                out.extend(sub_items);
            }
            other => out.push(other.clone()),
        }
    }
    Ok(out)
}
