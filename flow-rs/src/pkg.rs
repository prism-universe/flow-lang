//! Capability-locked package manager (`flow add <path> [--trust]`) with SHA-256 `flow.lock`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::capabilities::collect_capability_details;
use crate::checker::TypeChecker;
use crate::loader::load_program;
use crate::stdlib::sha256_hex;

#[derive(Debug, Clone)]
pub struct LockEntry {
    pub name: String,
    pub source: String,
    pub sha256: String,
    pub capabilities: Vec<String>,
    pub ffi: Vec<String>,
}

fn parse_str_list(raw: &str) -> Vec<String> {
    let inner = raw.trim().trim_start_matches('[').trim_end_matches(']').trim();
    if inner.is_empty() {
        return Vec::new();
    }
    inner
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn load_lockfile(lock_path: &Path) -> BTreeMap<String, LockEntry> {
    let mut map = BTreeMap::new();
    let Ok(text) = fs::read_to_string(lock_path) else {
        return map;
    };
    let mut cur: Option<LockEntry> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("[[package]]") || line.starts_with("[package.") {
            if let Some(e) = cur.take() {
                map.insert(e.name.clone(), e);
            }
            cur = Some(LockEntry {
                name: String::new(),
                source: String::new(),
                sha256: String::new(),
                capabilities: Vec::new(),
                ffi: Vec::new(),
            });
            continue;
        }
        if let (Some(e), Some((k, v))) = (cur.as_mut(), line.split_once('=')) {
            let key = k.trim();
            let val = v.trim();
            match key {
                "name" => e.name = val.trim_matches('"').to_string(),
                "source" => e.source = val.trim_matches('"').to_string(),
                "sha256" => e.sha256 = val.trim_matches('"').to_string(),
                "capabilities" => e.capabilities = parse_str_list(val),
                "ffi" => e.ffi = parse_str_list(val),
                _ => {}
            }
        }
    }
    if let Some(e) = cur {
        map.insert(e.name.clone(), e);
    }
    map
}

pub fn save_lockfile(lock_path: &Path, entries: &BTreeMap<String, LockEntry>) -> Result<(), String> {
    let mut out = String::from("# Flow capability-locked dependency lockfile (do not run postinstall scripts)\n");
    for e in entries.values() {
        let caps = e.capabilities.iter().map(|c| format!("\"{}\"", c)).collect::<Vec<_>>().join(", ");
        let ffi = e.ffi.iter().map(|f| format!("\"{}\"", f)).collect::<Vec<_>>().join(", ");
        out.push_str(&format!(
            "\n[[package]]\nname = \"{}\"\nsource = \"{}\"\nsha256 = \"{}\"\ncapabilities = [{}]\nffi = [{}]\n",
            e.name, e.source, e.sha256, caps, ffi
        ));
    }
    fs::write(lock_path, out).map_err(|err| format!("Failed writing flow.lock: {}", err))
}

/// Add a local Flow package file (`.fl`), verify it statically, check capability escalation, and lock SHA-256.
pub fn add_package(src_path: &str, trust: bool) -> Result<LockEntry, String> {
    let src = Path::new(src_path);
    if !src.is_file() {
        return Err(format!("Package file not found: {}", src_path));
    }
    let bytes = fs::read(src).map_err(|e| format!("Failed reading {}: {}", src_path, e))?;
    let source_text = String::from_utf8(bytes.clone()).map_err(|_| "Package file must be valid UTF-8".to_string())?;
    let hash = sha256_hex(&bytes);

    let name = src
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "Invalid package filename".to_string())?
        .to_string();

    // Static verification & capability extraction (zero code execution!)
    let prog = load_program(&source_text, src_path).map_err(|e| e.to_string())?;
    let mut checker = TypeChecker::new();
    checker.check(&prog).map_err(|e| e.to_string())?;
    let (caps, ffi) = collect_capability_details(&prog);

    let lock_path = Path::new("flow.lock");
    let mut lock = load_lockfile(lock_path);

    // Block silent capability escalation on package updates unless --trust is explicitly passed
    if let Some(prev) = lock.get(&name) {
        let new_caps: Vec<&String> = caps.iter().filter(|c| !prev.capabilities.contains(*c)).collect();
        let new_ffi: Vec<&String> = ffi.iter().filter(|f| !prev.ffi.contains(*f)).collect();
        if (!new_caps.is_empty() || !new_ffi.is_empty()) && !trust {
            return Err(format!(
                "SECURITY BLOCK: Package '{}' escalated permissions! New capabilities: {:?}, new FFI: {:?}. Review the package and re-run with --trust to approve.",
                name, new_caps, new_ffi
            ));
        }
    }

    let pkg_dir = Path::new(".flow_pkgs");
    fs::create_dir_all(pkg_dir).map_err(|e| format!("Failed creating .flow_pkgs: {}", e))?;
    let dest = pkg_dir.join(format!("{}.fl", name));
    fs::write(&dest, &bytes).map_err(|e| format!("Failed writing {}: {}", dest.display(), e))?;

    let entry = LockEntry {
        name: name.clone(),
        source: src_path.replace('\\', "/"),
        sha256: hash,
        capabilities: caps,
        ffi,
    };
    lock.insert(name, entry.clone());
    save_lockfile(lock_path, &lock)?;
    Ok(entry)
}
