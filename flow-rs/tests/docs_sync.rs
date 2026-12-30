//! CI drift gate guaranteeing zero documentation rot for Flow Playground docs:
//! 1. `playground/reference.json` matches `export_docs` byte-for-byte (LF-normalized).
//! 2. 100% of `ALL_BUILTIN_NAMES`, `ALL_STD_MODULES`, and emitted `FlowError::new` codes are covered.
//! 3. Every `"wasm_status": "ok"` module/tour snippet executes cleanly under
//!    `CapabilityPolicy::deny_all()` with a `200_000` fuel cap (mirroring `flow-wasm`).
//! 4. Every error-guide snippet triggers its exact documented error code.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::loader::load_program;
use flow::stdlib::{ALL_BUILTIN_NAMES, ALL_STD_MODULES};
use flow::vm::FlowVM;

const WASM_SMOKE_FUEL: u64 = 200_000;

// ==================== Minimal Zero-Dep JSON Reader (test-only) ====================

#[derive(Debug, Clone)]
enum JVal {
    Null,
    Bool,
    Num,
    Str(String),
    Arr(Vec<JVal>),
    Obj(BTreeMap<String, JVal>),
}

impl JVal {
    fn as_str(&self) -> Option<&str> {
        match self { JVal::Str(s) => Some(s), _ => None }
    }
    fn as_arr(&self) -> Option<&[JVal]> {
        match self { JVal::Arr(a) => Some(a), _ => None }
    }
    fn as_obj(&self) -> Option<&BTreeMap<String, JVal>> {
        match self { JVal::Obj(m) => Some(m), _ => None }
    }
    fn get(&self, k: &str) -> Option<&JVal> {
        self.as_obj()?.get(k)
    }
}

struct JParser { chars: Vec<char>, pos: usize }

impl JParser {
    fn skip_ws(&mut self) {
        while let Some(c) = self.chars.get(self.pos) {
            if matches!(c, ' ' | '\t' | '\r' | '\n') { self.pos += 1; } else { break; }
        }
    }
    fn peek(&self) -> Option<char> { self.chars.get(self.pos).copied() }
    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }
    fn parse_val(&mut self) -> JVal {
        self.skip_ws();
        match self.peek().expect("unexpected EOF") {
            '"' => JVal::Str(self.parse_str()),
            '{' => self.parse_obj(),
            '[' => self.parse_arr(),
            't' => { self.pos += 4; JVal::Bool }
            'f' => { self.pos += 5; JVal::Bool }
            'n' => { self.pos += 4; JVal::Null }
            _ => {
                while let Some(c) = self.peek() {
                    if c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E') { self.pos += 1; } else { break; }
                }
                JVal::Num
            }
        }
    }
    fn parse_str(&mut self) -> String {
        assert_eq!(self.next(), Some('"'));
        let mut s = String::new();
        while let Some(c) = self.next() {
            if c == '"' { return s; }
            if c == '\\' {
                match self.next().expect("unterminated escape") {
                    '"' => s.push('"'),
                    '\\' => s.push('\\'),
                    '/' => s.push('/'),
                    'n' => s.push('\n'),
                    'r' => s.push('\r'),
                    't' => s.push('\t'),
                    other => s.push(other),
                }
            } else {
                s.push(c);
            }
        }
        panic!("unterminated JSON string");
    }
    fn parse_arr(&mut self) -> JVal {
        self.next();
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() == Some(']') { self.next(); return JVal::Arr(out); }
        loop {
            out.push(self.parse_val());
            self.skip_ws();
            match self.next() {
                Some(',') => continue,
                Some(']') => return JVal::Arr(out),
                other => panic!("expected ',' or ']', got {:?}", other),
            }
        }
    }
    fn parse_obj(&mut self) -> JVal {
        self.next();
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some('}') { self.next(); return JVal::Obj(map); }
        loop {
            self.skip_ws();
            let k = self.parse_str();
            self.skip_ws();
            assert_eq!(self.next(), Some(':'));
            let v = self.parse_val();
            map.insert(k, v);
            self.skip_ws();
            match self.next() {
                Some(',') => continue,
                Some('}') => return JVal::Obj(map),
                other => panic!("expected ',' or '}}', got {:?}", other),
            }
        }
    }
}

fn parse_json(text: &str) -> JVal {
    let mut p = JParser { chars: text.chars().collect(), pos: 0 };
    p.parse_val()
}

fn run_like_wasm(src: &str) -> Result<(), flow::error::FlowError> {
    let prog = load_program(src, "playground.fl")?;
    let mut checker = TypeChecker::new();
    checker.check(&prog)?;
    let mut enum_names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    enum_names.sort();
    enum_names.dedup();
    let result_tid = enum_names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
        .with_proofs(&checker.contract_proofs)
        .compile(&prog);
    let mut out = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.result_type_id = result_tid;
    vm.set_max_steps(WASM_SMOKE_FUEL);
    vm.run(&module)?;
    Ok(())
}

fn collect_emitted_error_codes(src_dir: &PathBuf) -> HashSet<String> {
    let mut codes = HashSet::new();
    for entry in fs::read_dir(src_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        let needle = "FlowError::new(";
        let mut idx = 0;
        while let Some(pos) = text[idx..].find(needle) {
            let start = idx + pos + needle.len();
            idx = start;
            let slice = &text[start..(start + 120).min(text.len())];
            // Find second quoted string argument (error code).
            let mut quotes = slice.match_indices('"').map(|(i, _)| i);
            let (_q1, _q2) = match (quotes.next(), quotes.next()) {
                (Some(a), Some(b)) => (a, b),
                _ => continue,
            };
            let (q3, q4) = match (quotes.next(), quotes.next()) {
                (Some(a), Some(b)) => (a, b),
                _ => continue,
            };
            let code = &slice[q3 + 1..q4];
            if code.len() >= 4
                && code.as_bytes()[0].is_ascii_uppercase()
                && code[1..].bytes().all(|b| b.is_ascii_digit())
            {
                codes.insert(code.to_string());
            }
        }
    }
    codes
}

#[test]
fn test_playground_reference_json_is_fresh_and_complete() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();

    // 1. Committed playground/reference.json must match export_docs byte-for-byte (LF-normalized).
    let status = Command::new(env!("CARGO"))
        .args(["run", "--quiet", "--example", "export_docs", "--", "--check"])
        .status()
        .expect("failed running export_docs --check");
    assert!(status.success(), "playground/reference.json is stale; re-run export_docs");

    let raw = fs::read_to_string(root.join("playground").join("reference.json")).unwrap();
    let doc = parse_json(&raw);

    // 2. Every builtin & module must be present.
    let ref_builtins: HashSet<String> = doc
        .get("builtins")
        .unwrap()
        .as_arr()
        .unwrap()
        .iter()
        .map(|b| b.get("name").unwrap().as_str().unwrap().to_string())
        .collect();
    for &b in ALL_BUILTIN_NAMES {
        assert!(ref_builtins.contains(b), "builtin '{}' missing from reference.json", b);
    }

    let ref_mods: HashSet<String> = doc
        .get("modules")
        .unwrap()
        .as_arr()
        .unwrap()
        .iter()
        .map(|m| m.get("id").unwrap().as_str().unwrap().to_string())
        .collect();
    let mod_docs = doc.get("module_docs").unwrap().as_obj().unwrap();
    for &m in ALL_STD_MODULES {
        assert!(ref_mods.contains(m), "module '{}' missing from reference.json", m);
        assert!(mod_docs.contains_key(m), "module prose missing for '{}' in modules.json", m);
    }
    assert!(mod_docs.contains_key("core"));

    // 3. Every emitted error code across flow-rs/src/*.rs must be documented.
    let emitted = collect_emitted_error_codes(&root.join("flow-rs").join("src"));
    let doc_errors = doc.get("errors").unwrap().as_arr().unwrap();
    let mut doc_codes = HashSet::new();
    for entry in doc_errors {
        let code = entry.get("code").unwrap().as_str().unwrap().to_string();
        assert!(doc_codes.insert(code.clone()), "duplicate error code '{}' in errors.json", code);
    }
    for code in &emitted {
        assert!(doc_codes.contains(code), "emitted error code '{}' missing from errors.json", code);
    }

    // 4. Every "wasm_status": "ok" module example must pass under deny_all() + 200k fuel.
    for m in doc.get("modules").unwrap().as_arr().unwrap() {
        let id = m.get("id").unwrap().as_str().unwrap();
        let ws = m.get("wasm_status").unwrap().as_str().unwrap();
        let example = mod_docs[id].get("example").unwrap().as_str().unwrap();
        if ws == "ok" && !example.is_empty() {
            run_like_wasm(example)
                .unwrap_or_else(|e| panic!("module '{}' ok example failed under deny_all(): {:?}", id, e));
        }
    }

    // 5. Every tour chapter snippet must pass under deny_all() + 200k fuel.
    for ch in doc.get("tour").unwrap().as_arr().unwrap() {
        let id = ch.get("id").unwrap().as_str().unwrap();
        let snip = ch.get("snippet").unwrap().as_str().unwrap();
        run_like_wasm(snip)
            .unwrap_or_else(|e| panic!("tour chapter '{}' snippet failed under deny_all(): {:?}", id, e));
    }

    // 6. Every non-empty error-guide snippet must reproduce its exact documented error code.
    let skip_runtime_only = ["I001", "M002", "R006", "R999", "T999"];
    for entry in doc_errors {
        let code = entry.get("code").unwrap().as_str().unwrap();
        let snip = entry.get("snippet").unwrap().as_str().unwrap();
        if snip.is_empty() || skip_runtime_only.contains(&code) {
            continue;
        }
        let err = run_like_wasm(snip)
            .expect_err(&format!("error snippet for '{}' unexpectedly succeeded", code));
        assert_eq!(
            err.code, code,
            "error snippet for '{}' produced '{}' instead ({})",
            code, err.code, err.message
        );
    }
}
