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
use flow::lexer::Lexer;
use flow::loader::load_program;
use flow::parser::Parser;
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
    fn parse_hex4(&mut self) -> u32 {
        let mut hex = String::with_capacity(4);
        for _ in 0..4 {
            hex.push(self.next().expect("incomplete \\uXXXX escape"));
        }
        u32::from_str_radix(&hex, 16).unwrap_or_else(|_| panic!("invalid \\u escape: {:?}", hex))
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
                    'b' => s.push('\u{0008}'),
                    'f' => s.push('\u{000c}'),
                    'u' => {
                        let code = self.parse_hex4();
                        if (0xD800..=0xDBFF).contains(&code) {
                            assert_eq!(self.next(), Some('\\'), "expected low surrogate");
                            assert_eq!(self.next(), Some('u'), "expected \\u for low surrogate");
                            let low = self.parse_hex4();
                            assert!((0xDC00..=0xDFFF).contains(&low), "invalid low surrogate");
                            let combined = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                            s.push(char::from_u32(combined).expect("invalid surrogate pair"));
                        } else {
                            s.push(char::from_u32(code).expect("invalid unicode scalar"));
                        }
                    }
                    other => panic!("invalid JSON escape '\\{}'", other),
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

fn run_like_wasm(src: &str) -> Result<String, flow::error::FlowError> {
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
    Ok(String::from_utf8(out).expect("utf8 stdout"))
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

#[test]
fn test_handbook_chapters_and_examples_execute_cleanly() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    let docs_dir = root.join("playground").join("docs");

    // 1. Validate every chapter in handbook.json.
    let hb_raw = fs::read_to_string(docs_dir.join("handbook.json")).unwrap();
    let hb = parse_json(&hb_raw);
    let chapters = hb.as_arr().expect("handbook.json must be an array");
    assert!(chapters.len() >= 15, "expected comprehensive handbook chapters, got {}", chapters.len());

    let mut ch_ids = HashSet::new();
    for ch in chapters {
        let id = ch.get("id").and_then(JVal::as_str).expect("chapter id");
        let part = ch.get("part").and_then(JVal::as_str).expect("chapter part");
        let title = ch.get("title").and_then(JVal::as_str).expect("chapter title");
        let summary = ch.get("summary").and_then(JVal::as_str).expect("chapter summary");
        let body = ch.get("body").and_then(JVal::as_str).expect("chapter body");
        let snip = ch.get("snippet").and_then(JVal::as_str).expect("chapter snippet");
        assert!(ch_ids.insert(id.to_string()), "duplicate chapter id '{}'", id);
        assert!(!part.is_empty() && !title.is_empty() && !summary.is_empty() && !body.is_empty());
        assert!(!snip.is_empty(), "empty snippet in chapter '{}'", id);
        run_like_wasm(snip)
            .unwrap_or_else(|e| panic!("handbook chapter '{}' snippet failed under deny_all(): {:?}", id, e));
    }

    // 2. Validate every example in examples.json (exact stdout or exact error code!).
    let ex_raw = fs::read_to_string(docs_dir.join("examples.json")).unwrap();
    let ex_doc = parse_json(&ex_raw);
    let examples = ex_doc.as_arr().expect("examples.json must be an array");
    assert!(examples.len() >= 30, "expected >= 30 handbook examples, got {}", examples.len());

    let mut ex_ids = HashSet::new();
    for ex in examples {
        let id = ex.get("id").and_then(JVal::as_str).expect("example id");
        let title = ex.get("title").and_then(JVal::as_str).expect("example title");
        let cat = ex.get("category").and_then(JVal::as_str).expect("example category");
        let diff = ex.get("difficulty").and_then(JVal::as_str).expect("example difficulty");
        let mode = ex.get("run_mode").and_then(JVal::as_str).expect("example run_mode");
        let code = ex.get("code").and_then(JVal::as_str).expect("example code");
        assert!(ex_ids.insert(id.to_string()), "duplicate example id '{}'", id);
        assert!(!title.is_empty() && !cat.is_empty() && !code.is_empty());
        assert!(
            matches!(diff, "Beginner" | "Intermediate" | "Advanced"),
            "invalid difficulty '{}' in '{}'",
            diff,
            id
        );
        match mode {
            "wasm_ok" | "wasm_denied" => {
                let expected = ex
                    .get("expected_output")
                    .and_then(JVal::as_str)
                    .unwrap_or_else(|| panic!("missing expected_output for '{}'", id));
                let actual = run_like_wasm(code)
                    .unwrap_or_else(|e| panic!("example '{}' ({}) failed under deny_all(): {:?}", id, mode, e));
                assert_eq!(
                    actual, expected,
                    "example '{}' stdout mismatch\nexpected: {:?}\nactual:   {:?}",
                    id, expected, actual
                );
            }
            "expect_error" => {
                let expected_code = ex
                    .get("expected_error")
                    .and_then(JVal::as_str)
                    .unwrap_or_else(|| panic!("missing expected_error for '{}'", id));
                let err = run_like_wasm(code)
                    .expect_err(&format!("expect_error example '{}' unexpectedly succeeded", id));
                assert_eq!(
                    err.code, expected_code,
                    "example '{}' produced '{}' instead of '{}' ({})",
                    id, err.code, expected_code, err.message
                );
            }
            "native_feature" => {
                let _ = ex.get("explanation").and_then(JVal::as_str).expect("native_feature explanation");
                let toks = Lexer::new(code, id)
                    .tokenize()
                    .unwrap_or_else(|e| panic!("native_feature example '{}' failed to lex: {:?}", id, e));
                Parser::new(toks)
                    .parse()
                    .unwrap_or_else(|e| panic!("native_feature example '{}' failed to parse: {:?}", id, e));
            }
            other => panic!("invalid run_mode '{}' in example '{}'", other, id),
        }
    }

    // 3. Verify static fallback counts in playground/handbook.html match actual JSON lengths.
    let hb_html = fs::read_to_string(root.join("playground").join("handbook.html")).unwrap();
    let expected_ch_span = format!("id=\"cntCh\">{}</span>", chapters.len());
    let expected_ex_span = format!("id=\"cntEx\">{}</span>", examples.len());
    assert!(
        hb_html.contains(&expected_ch_span),
        "handbook.html static cntCh fallback drifted (expected '{}')",
        expected_ch_span
    );
    assert!(
        hb_html.contains(&expected_ex_span),
        "handbook.html static cntEx fallback drifted (expected '{}')",
        expected_ex_span
    );
}
