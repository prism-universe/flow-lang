//! Zero-dependency stdio JSON-RPC LSP server (`flow lsp`).
//! Supports live diagnostics, hover (types + contract proofs + capabilities),
//! go-to-definition, document symbols, Quick Fix code actions, formatting,
//! autocomplete/completion, signature help, token-based rename, and semantic tokens.

use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead, Write};

use crate::ast::{Program, TopItem};
use crate::capabilities::{builtin_capability, collect_capability_details};
use crate::checker::TypeChecker;
use crate::error::{json_escape, FlowError, SourceSpan};
use crate::fmt::format_program;
use crate::lexer::Lexer;
use crate::loader::load_program;
use crate::parser::Parser;
use crate::stdlib::{builtin_sig, std_module_for_builtin, ALL_BUILTIN_NAMES, ALL_STD_MODULES};
use crate::token::{lookup_keyword, TokenKind};

// ==================== Minimal Zero-Dep JSON Parser ====================

#[allow(dead_code)]
#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(HashMap<String, Json>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.get(key),
            _ => None,
        }
    }
    fn get_idx(&self, idx: usize) -> Option<&Json> {
        match self {
            Json::Arr(xs) => xs.get(idx),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    fn as_usize(&self) -> Option<usize> {
        match self {
            Json::Num(n) => n.parse::<usize>().ok(),
            _ => None,
        }
    }
    fn id_raw(&self) -> String {
        match self {
            Json::Num(n) => n.clone(),
            Json::Str(s) => json_escape(s),
            _ => "null".to_string(),
        }
    }
}

struct JsonReader {
    chars: Vec<char>,
    pos: usize,
}

impl JsonReader {
    fn skip_ws(&mut self) {
        while self.pos < self.chars.len() && matches!(self.chars[self.pos], ' ' | '\t' | '\r' | '\n') {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }
    fn parse(&mut self) -> Option<Json> {
        self.skip_ws();
        match self.peek()? {
            '"' => Some(Json::Str(self.parse_str()?)),
            '{' => self.parse_obj(),
            '[' => self.parse_arr(),
            't' => self.expect_lit("true", Json::Bool(true)),
            'f' => self.expect_lit("false", Json::Bool(false)),
            'n' => self.expect_lit("null", Json::Null),
            c if c == '-' || c.is_ascii_digit() => self.parse_num(),
            _ => None,
        }
    }
    fn expect_lit(&mut self, lit: &str, val: Json) -> Option<Json> {
        for ch in lit.chars() {
            if self.next()? != ch {
                return None;
            }
        }
        Some(val)
    }
    fn parse_str(&mut self) -> Option<String> {
        self.next()?; // '"'
        let mut s = String::new();
        while let Some(c) = self.next() {
            if c == '"' {
                return Some(s);
            }
            if c == '\\' {
                match self.next()? {
                    '"' => s.push('"'),
                    '\\' => s.push('\\'),
                    '/' => s.push('/'),
                    'b' => s.push('\u{0008}'),
                    'f' => s.push('\u{000c}'),
                    'n' => s.push('\n'),
                    'r' => s.push('\r'),
                    't' => s.push('\t'),
                    'u' => {
                        let mut hex = String::with_capacity(4);
                        for _ in 0..4 {
                            hex.push(self.next()?);
                        }
                        if let Ok(code) = u32::from_str_radix(&hex, 16) {
                            if let Some(ch) = char::from_u32(code) {
                                s.push(ch);
                            }
                        }
                    }
                    other => s.push(other),
                }
            } else {
                s.push(c);
            }
        }
        None
    }
    fn parse_num(&mut self) -> Option<Json> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.next();
        }
        while self.peek().map(|c| c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-')).unwrap_or(false) {
            self.next();
        }
        let raw: String = self.chars[start..self.pos].iter().collect();
        Some(Json::Num(raw))
    }
    fn parse_arr(&mut self) -> Option<Json> {
        self.next()?; // '['
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() == Some(']') {
            self.next();
            return Some(Json::Arr(out));
        }
        loop {
            out.push(self.parse()?);
            self.skip_ws();
            match self.next()? {
                ',' => continue,
                ']' => return Some(Json::Arr(out)),
                _ => return None,
            }
        }
    }
    fn parse_obj(&mut self) -> Option<Json> {
        self.next()?; // '{'
        let mut map = HashMap::new();
        self.skip_ws();
        if self.peek() == Some('}') {
            self.next();
            return Some(Json::Obj(map));
        }
        loop {
            self.skip_ws();
            if self.peek()? != '"' {
                return None;
            }
            let key = self.parse_str()?;
            self.skip_ws();
            if self.next()? != ':' {
                return None;
            }
            let val = self.parse()?;
            map.insert(key, val);
            self.skip_ws();
            match self.next()? {
                ',' => continue,
                '}' => return Some(Json::Obj(map)),
                _ => return None,
            }
        }
    }
}

fn parse_json(text: &str) -> Option<Json> {
    let mut r = JsonReader { chars: text.chars().collect(), pos: 0 };
    r.parse()
}

// ==================== LSP Framing ====================

fn read_lsp_message(reader: &mut impl BufRead) -> Option<String> {
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 {
            return None;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
            content_length = rest.trim().parse::<usize>().ok()?;
        }
    }
    if content_length == 0 {
        return None;
    }
    let mut buf = vec![0u8; content_length];
    reader.read_exact(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

fn write_lsp_message(out: &mut impl Write, body: &str) {
    let _ = write!(out, "Content-Length: {}\r\n\r\n{}", body.len(), body);
    let _ = out.flush();
}

// ==================== Helpers: Ranges & Identifiers ====================

fn span_to_range(span: Option<&SourceSpan>) -> (usize, usize, usize, usize) {
    match span {
        Some(s) => (
            s.line.saturating_sub(1),
            s.col.saturating_sub(1),
            s.end_line.saturating_sub(1),
            s.end_col.saturating_sub(1).max(s.col),
        ),
        None => (0, 0, 0, 1),
    }
}

fn range_json(sl: usize, sc: usize, el: usize, ec: usize) -> String {
    format!(
        "{{\"start\":{{\"line\":{},\"character\":{}}},\"end\":{{\"line\":{},\"character\":{}}}}}",
        sl, sc, el, ec
    )
}

fn word_at_position(text: &str, line0: usize, col0: usize) -> Option<String> {
    let line = text.lines().nth(line0)?;
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() {
        return None;
    }
    let mut idx = col0.min(chars.len().saturating_sub(1));
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    if !is_ident(chars[idx]) && idx > 0 && is_ident(chars[idx - 1]) {
        idx -= 1;
    }
    if !is_ident(chars[idx]) {
        return None;
    }
    let mut start = idx;
    while start > 0 && is_ident(chars[start - 1]) {
        start -= 1;
    }
    let mut end = idx + 1;
    while end < chars.len() && is_ident(chars[end]) {
        end += 1;
    }
    Some(chars[start..end].iter().collect())
}

// ==================== Per-Document Analysis Cache ====================

#[derive(Clone)]
struct FnSignatureInfo {
    label: String,
    params: Vec<String>,
    doc: String,
}

#[derive(Default)]
struct DocState {
    text: String,
    last_error: Option<FlowError>,
    definitions: HashMap<String, SourceSpan>,
    hover_docs: HashMap<String, String>,
    symbols_json: String,
    signatures: HashMap<String, FnSignatureInfo>,
    fn_names: HashSet<String>,
    type_names: HashSet<String>,
    enum_names: HashSet<String>,
    variant_names: HashSet<String>,
    let_names: HashSet<String>,
    param_names: HashSet<String>,
}

fn uri_to_filename(uri: &str) -> &str {
    uri.strip_prefix("file:///").or_else(|| uri.strip_prefix("file://")).unwrap_or(uri)
}

fn path_to_file_uri(path: &str, fallback_uri: &str) -> String {
    if path.is_empty() || path == uri_to_filename(fallback_uri) {
        return fallback_uri.to_string();
    }
    let norm = path.replace('\\', "/");
    if norm.starts_with('/') {
        format!("file://{}", norm)
    } else if norm.len() >= 2 && norm.as_bytes()[1] == b':' {
        format!("file:///{}", norm)
    } else {
        format!("file:///{}", norm)
    }
}

fn build_symbols_json(prog: &Program) -> String {
    let mut out = Vec::new();
    for item in &prog.items {
        match item {
            TopItem::Type(td) => {
                let (sl, sc, el, ec) = span_to_range(Some(&td.span));
                let r = range_json(sl, sc, el, ec);
                let children: Vec<String> = td
                    .fields
                    .iter()
                    .map(|f| {
                        let (fl, fc, fel, fec) = span_to_range(Some(&f.span));
                        let fr = range_json(fl, fc, fel, fec);
                        format!(
                            "{{\"name\":{},\"kind\":8,\"range\":{},\"selectionRange\":{}}}",
                            json_escape(&f.name),
                            fr,
                            fr
                        )
                    })
                    .collect();
                out.push(format!(
                    "{{\"name\":{},\"kind\":23,\"range\":{},\"selectionRange\":{},\"children\":[{}]}}",
                    json_escape(&td.name),
                    r,
                    r,
                    children.join(",")
                ));
            }
            TopItem::Enum(ed) => {
                let (sl, sc, el, ec) = span_to_range(Some(&ed.span));
                let r = range_json(sl, sc, el, ec);
                let children: Vec<String> = ed
                    .variants
                    .iter()
                    .map(|v| {
                        let (vl, vc, vel, vec_) = span_to_range(Some(&v.span));
                        let vr = range_json(vl, vc, vel, vec_);
                        format!(
                            "{{\"name\":{},\"kind\":22,\"range\":{},\"selectionRange\":{}}}",
                            json_escape(&v.name),
                            vr,
                            vr
                        )
                    })
                    .collect();
                out.push(format!(
                    "{{\"name\":{},\"kind\":10,\"range\":{},\"selectionRange\":{},\"children\":[{}]}}",
                    json_escape(&ed.name),
                    r,
                    r,
                    children.join(",")
                ));
            }
            TopItem::Fn(f) => {
                let (sl, sc, el, ec) = span_to_range(Some(&f.span));
                let r = range_json(sl, sc, el, ec);
                out.push(format!(
                    "{{\"name\":{},\"kind\":12,\"range\":{},\"selectionRange\":{}}}",
                    json_escape(&f.name),
                    r,
                    r
                ));
            }
            TopItem::ExternFn(ext) => {
                let (sl, sc, el, ec) = span_to_range(Some(&ext.span));
                let r = range_json(sl, sc, el, ec);
                out.push(format!(
                    "{{\"name\":{},\"detail\":\"extern\",\"kind\":12,\"range\":{},\"selectionRange\":{}}}",
                    json_escape(&ext.name),
                    r,
                    r
                ));
            }
            TopItem::Let(l) => {
                let (sl, sc, el, ec) = span_to_range(Some(&l.span));
                let r = range_json(sl, sc, el, ec);
                out.push(format!(
                    "{{\"name\":{},\"kind\":13,\"range\":{},\"selectionRange\":{}}}",
                    json_escape(&l.name),
                    r,
                    r
                ));
            }
            TopItem::Test(t) => {
                let (sl, sc, el, ec) = span_to_range(Some(&t.span));
                let r = range_json(sl, sc, el, ec);
                out.push(format!(
                    "{{\"name\":{},\"detail\":\"test\",\"kind\":6,\"range\":{},\"selectionRange\":{}}}",
                    json_escape(&format!("test \"{}\"", t.name)),
                    r,
                    r
                ));
            }
            TopItem::Import(_) | TopItem::Expr(_) => {}
        }
    }
    format!("[{}]", out.join(","))
}

fn type_node_str(tn: &crate::ast::TypeNode) -> String {
    match tn {
        crate::ast::TypeNode::Named { name, args, .. } => {
            if args.is_empty() {
                name.clone()
            } else {
                let inner: Vec<String> = args.iter().map(type_node_str).collect();
                format!("{}<{}>", name, inner.join(", "))
            }
        }
        crate::ast::TypeNode::Fn { params, ret, .. } => {
            let ps: Vec<String> = params.iter().map(type_node_str).collect();
            format!("({}) -> {}", ps.join(", "), type_node_str(ret))
        }
    }
}

fn analyze_doc(uri: &str, text: &str) -> (DocState, String) {
    let filename = uri_to_filename(uri);
    let mut state = DocState {
        text: text.to_string(),
        symbols_json: "[]".to_string(),
        ..DocState::default()
    };

    // Always try parsing for outline symbols, definitions, completion, signature help, and semantic tokens even if type-checking fails.
    let parsed_only = Lexer::new(text, filename).tokenize().and_then(|t| Parser::new(t).parse());
    if let Ok(ref prog) = parsed_only {
        state.symbols_json = build_symbols_json(prog);
        for item in &prog.items {
            match item {
                TopItem::Fn(f) => {
                    state.definitions.insert(f.name.clone(), f.span.clone());
                    state.fn_names.insert(f.name.clone());
                    let ps: Vec<String> = f.params.iter().map(|p| format!("{}: {}", p.name, type_node_str(&p.type_ann))).collect();
                    let ret = f.ret_type.as_ref().map(type_node_str).unwrap_or_else(|| "Unit".to_string());
                    let label = format!("fn {}({}) -> {}", f.name, ps.join(", "), ret);
                    let doc = format!("```flow\n{}\n```", label);
                    state.signatures.insert(f.name.clone(), FnSignatureInfo { label, params: ps, doc: doc.clone() });
                    state.hover_docs.entry(f.name.clone()).or_insert(doc);
                    for p in &f.params {
                        state.param_names.insert(p.name.clone());
                    }
                }
                TopItem::ExternFn(ext) => {
                    state.definitions.insert(ext.name.clone(), ext.span.clone());
                    state.fn_names.insert(ext.name.clone());
                    let ps: Vec<String> = ext.params.iter().map(|p| format!("{}: {}", p.name, type_node_str(&p.type_ann))).collect();
                    let ret = type_node_str(&ext.ret_type);
                    let bind = ext.binding.as_deref().unwrap_or("host");
                    let label = format!("extern {:?} fn {}({}) -> {}", bind, ext.name, ps.join(", "), ret);
                    let doc = format!("```flow\n{}\n```\n\nCapability: `ffi.call`", label);
                    state.signatures.insert(ext.name.clone(), FnSignatureInfo { label, params: ps, doc: doc.clone() });
                    state.hover_docs.entry(ext.name.clone()).or_insert(doc);
                    for p in &ext.params {
                        state.param_names.insert(p.name.clone());
                    }
                }
                TopItem::Type(td) => {
                    state.definitions.insert(td.name.clone(), td.span.clone());
                    state.type_names.insert(td.name.clone());
                }
                TopItem::Enum(ed) => {
                    state.definitions.insert(ed.name.clone(), ed.span.clone());
                    state.enum_names.insert(ed.name.clone());
                    for v in &ed.variants {
                        state.definitions.insert(v.name.clone(), v.span.clone());
                        state.variant_names.insert(v.name.clone());
                    }
                }
                TopItem::Let(l) => {
                    state.definitions.insert(l.name.clone(), l.span.clone());
                    state.let_names.insert(l.name.clone());
                }
                _ => {}
            }
        }
    }

    let diag_json = match load_program(text, filename) {
        Err(err) => {
            let d = format_diagnostic(&err);
            state.last_error = Some(err);
            d
        }
        Ok(prog) => {
            let mut checker = TypeChecker::new();
            match checker.check(&prog) {
                Err(err) => {
                    let d = format_diagnostic(&err);
                    state.last_error = Some(err);
                    d
                }
                Ok(()) => {
                    let (caps, _ffi) = collect_capability_details(&prog);
                    let fn_effects = crate::effects::infer_effects(&prog);
                    let mut proofs_by_fn: HashMap<String, Vec<(&str, &str)>> = HashMap::new();
                    for p in &checker.contract_proofs {
                        proofs_by_fn.entry(p.fn_name.clone()).or_default().push((&p.kind, p.status));
                    }

                    for item in &prog.items {
                        match item {
                            TopItem::Fn(f) => {
                                state.definitions.entry(f.name.clone()).or_insert_with(|| f.span.clone());
                                if let Some((ptys, ret)) = checker.fn_sigs.get(&f.name) {
                                    let ps: Vec<String> = f
                                        .params
                                        .iter()
                                        .zip(ptys.iter())
                                        .map(|(p, t)| format!("{}: {}", p.name, t))
                                        .collect();
                                    let label = format!("fn {}({}) -> {}", f.name, ps.join(", "), ret);
                                    let mut doc = format!("```flow\n{}\n```", label);
                                    if let Some(ps_list) = proofs_by_fn.get(&f.name) {
                                        let badges: Vec<String> = ps_list
                                            .iter()
                                            .map(|(k, st)| format!("`{}`: **{}**", k, st))
                                            .collect();
                                        doc.push_str(&format!("\n\nContracts: {}", badges.join(" | ")));
                                    }
                                    if let Some(effs) = fn_effects.get(&f.name) {
                                        if effs.is_empty() {
                                            doc.push_str("\n\nEffects: **pure**");
                                        } else {
                                            doc.push_str(&format!("\n\nEffects: `{}`", effs.join("`, `")));
                                        }
                                    }
                                    if !caps.is_empty() {
                                        doc.push_str(&format!("\n\nFile capabilities: `{}`", caps.join("`, `")));
                                    }
                                    state.signatures.insert(
                                        f.name.clone(),
                                        FnSignatureInfo { label, params: ps, doc: doc.clone() },
                                    );
                                    state.hover_docs.insert(f.name.clone(), doc);
                                }
                            }
                            TopItem::ExternFn(ext) => {
                                state.definitions.entry(ext.name.clone()).or_insert_with(|| ext.span.clone());
                                if let Some((ptys, ret)) = checker.fn_sigs.get(&ext.name) {
                                    let ps: Vec<String> = ext
                                        .params
                                        .iter()
                                        .zip(ptys.iter())
                                        .map(|(p, t)| format!("{}: {}", p.name, t))
                                        .collect();
                                    let bind = ext.binding.as_deref().unwrap_or("host");
                                    let label = format!("extern {:?} fn {}({}) -> {}", bind, ext.name, ps.join(", "), ret);
                                    let doc = format!("```flow\n{}\n```\n\nCapability: `ffi.call`", label);
                                    state.signatures.insert(
                                        ext.name.clone(),
                                        FnSignatureInfo { label, params: ps, doc: doc.clone() },
                                    );
                                    state.hover_docs.insert(ext.name.clone(), doc);
                                }
                            }
                            TopItem::Type(td) => {
                                state.definitions.entry(td.name.clone()).or_insert_with(|| td.span.clone());
                                if let Some(fields) = checker.record_fields.get(&td.name) {
                                    let mut fnames: Vec<&String> = fields.keys().collect();
                                    fnames.sort();
                                    let lines: Vec<String> =
                                        fnames.iter().map(|k| format!("  {}: {}", k, fields[*k])).collect();
                                    state.hover_docs.insert(
                                        td.name.clone(),
                                        format!("```flow\ntype {} {{\n{}\n}}\n```", td.name, lines.join("\n")),
                                    );
                                }
                            }
                            TopItem::Enum(ed) => {
                                state.definitions.entry(ed.name.clone()).or_insert_with(|| ed.span.clone());
                                for v in &ed.variants {
                                    state.definitions.entry(v.name.clone()).or_insert_with(|| v.span.clone());
                                }
                                if let Some(info) = checker.enum_defs.get(&ed.name) {
                                    let tps = if info.type_params.is_empty() {
                                        String::new()
                                    } else {
                                        format!("<{}>", info.type_params.join(", "))
                                    };
                                    let vs: Vec<String> = info
                                        .variants
                                        .iter()
                                        .map(|v| match &v.payload_type {
                                            Some(pt) => format!("  {}({})", v.name, pt),
                                            None => format!("  {}", v.name),
                                        })
                                        .collect();
                                    state.hover_docs.insert(
                                        ed.name.clone(),
                                        format!("```flow\nenum {}{} {{\n{}\n}}\n```", ed.name, tps, vs.join("\n")),
                                    );
                                    for v in &info.variants {
                                        let vdoc = match &v.payload_type {
                                            Some(pt) => format!("```flow\n{}({}) -> {}{}\n```", v.name, pt, ed.name, tps),
                                            None => format!("```flow\n{} -> {}{}\n```", v.name, ed.name, tps),
                                        };
                                        state.hover_docs.insert(v.name.clone(), vdoc);
                                    }
                                }
                            }
                            TopItem::Let(l) => {
                                state.definitions.entry(l.name.clone()).or_insert_with(|| l.span.clone());
                                if let Some(ty) = checker.lookup_type(&l.name) {
                                    state.hover_docs.insert(
                                        l.name.clone(),
                                        format!("```flow\nlet {}: {}\n```", l.name, ty),
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                    "[]".to_string()
                }
            }
        }
    };

    let notif = format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{{\"uri\":{},\"diagnostics\":{}}}}}",
        json_escape(uri),
        diag_json
    );
    (state, notif)
}

fn format_diagnostic(err: &FlowError) -> String {
    let (sl, sc, el, ec) = span_to_range(err.span.as_ref());
    let msg = match &err.hint {
        Some(h) => format!("[{}] {} (hint: {})", err.code, err.message, h),
        None => format!("[{}] {}", err.code, err.message),
    };
    let data = match &err.replacement {
        Some(r) => format!(",\"data\":{{\"replacement\":{}}}", json_escape(r)),
        None => String::new(),
    };
    format!(
        "[{{\"range\":{},\"severity\":1,\"source\":\"flow\",\"code\":{},\"message\":{}{}}}]",
        range_json(sl, sc, el, ec),
        json_escape(err.code),
        json_escape(&msg),
        data
    )
}

fn builtin_hover(name: &str) -> Option<String> {
    let sig = builtin_sig(name)?;
    let ps: Vec<String> = sig.params.iter().map(|t| t.to_string()).collect();
    let mut doc = format!("```flow\nfn {}({}) -> {}\n```", name, ps.join(", "), sig.ret);
    if let Some(m) = std_module_for_builtin(name) {
        doc.push_str(&format!("\n\nModule: `{}`", m));
    }
    if let Some(cap) = builtin_capability(name) {
        doc.push_str(&format!("\n\nCapability: `{}`", cap));
    }
    Some(doc)
}

fn ranges_overlap(a: (usize, usize, usize, usize), b: (usize, usize, usize, usize)) -> bool {
    let a_end_before_b = (a.2, a.3) < (b.0, b.1);
    let b_end_before_a = (b.2, b.3) < (a.0, a.1);
    !a_end_before_b && !b_end_before_a
}

// ==================== Completion, Signature Help, Rename & Semantic Tokens ====================

const FLOW_KEYWORDS: &[&str] = &[
    "fn", "pure", "memo", "let", "mut", "type", "enum", "extern", "match", "test", "import",
    "require", "ensure", "if", "else", "for", "in", "loop", "max", "break", "continue",
    "sandbox", "dry_run", "true", "false", "result",
];

const BUILTIN_TYPES: &[&str] = &["Int", "Float", "String", "Bool", "Unit", "List", "Map", "Result"];

const SEMANTIC_TOKEN_LEGEND: &[&str] = &[
    "keyword", "type", "enum", "enumMember", "function", "variable",
    "number", "string", "operator", "parameter",
];

fn line_prefix(text: &str, line0: usize, col0: usize) -> String {
    let Some(line) = text.lines().nth(line0) else {
        return String::new();
    };
    line.chars().take(col0).collect()
}

fn ident_prefix(before: &str) -> &str {
    let mut start = before.len();
    for (idx, ch) in before.char_indices().rev() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            start = idx;
        } else {
            break;
        }
    }
    &before[start..]
}

fn build_completion_json(state: &DocState, line0: usize, col0: usize) -> String {
    let before = line_prefix(&state.text, line0, col0);
    let mut items = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    // Context: inside `import "std/..."`
    if let Some(imp_idx) = before.rfind("import \"") {
        let partial = &before[imp_idx + 8..];
        if !partial.contains('"') {
            for m in ALL_STD_MODULES {
                if m.starts_with(partial) {
                    items.push(format!(
                        "{{\"label\":{},\"kind\":9,\"detail\":\"Flow stdlib module\"}}",
                        json_escape(m)
                    ));
                }
            }
            return format!("[{}]", items.join(","));
        }
    }

    let prefix = ident_prefix(&before);
    let matches = |label: &str| prefix.is_empty() || label.starts_with(prefix);

    let mut push_item = |label: &str, kind: u8, detail: &str| {
        if matches(label) && seen.insert(label.to_string()) {
            items.push(format!(
                "{{\"label\":{},\"kind\":{},\"detail\":{}}}",
                json_escape(label),
                kind,
                json_escape(detail)
            ));
        }
    };

    // User-declared functions, types, enums, variants, lets
    for name in &state.fn_names {
        let detail = state.signatures.get(name).map(|s| s.label.as_str()).unwrap_or("fn");
        push_item(name, 3, detail);
    }
    for name in &state.type_names {
        push_item(name, 22, "type");
    }
    for name in &state.enum_names {
        push_item(name, 13, "enum");
    }
    for name in &state.variant_names {
        push_item(name, 20, "variant");
    }
    for name in &state.let_names {
        push_item(name, 6, "let");
    }
    // Keywords & builtin types
    for kw in FLOW_KEYWORDS {
        push_item(kw, 14, "keyword");
    }
    for ty in BUILTIN_TYPES {
        push_item(ty, 7, "builtin type");
    }
    // All builtins / std/*
    for name in ALL_BUILTIN_NAMES {
        if let Some(sig) = builtin_sig(name) {
            let ps: Vec<String> = sig.params.iter().map(|t| t.to_string()).collect();
            let mut detail = format!("({}) -> {}", ps.join(", "), sig.ret);
            if let Some(m) = std_module_for_builtin(name) {
                detail.push_str(&format!("  [{}]", m));
            }
            push_item(name, 3, &detail);
        }
    }
    format!("[{}]", items.join(","))
}

fn find_enclosing_call(text: &str, line0: usize, col0: usize) -> Option<(String, usize)> {
    // Convert (line0, col0) to char offset.
    let mut offset = 0usize;
    let mut cur_line = 0usize;
    let mut cur_col = 0usize;
    let chars: Vec<char> = text.chars().collect();
    while offset < chars.len() && (cur_line < line0 || (cur_line == line0 && cur_col < col0)) {
        if chars[offset] == '\n' {
            cur_line += 1;
            cur_col = 0;
        } else {
            cur_col += 1;
        }
        offset += 1;
    }

    let mut depth = 0i32;
    let mut commas = 0usize;
    let mut i = offset;
    while i > 0 {
        i -= 1;
        match chars[i] {
            ')' => depth += 1,
            '(' => {
                if depth == 0 {
                    // Read identifier immediately before '(' (skipping spaces).
                    let mut j = i;
                    while j > 0 && chars[j - 1] == ' ' {
                        j -= 1;
                    }
                    let end = j;
                    while j > 0 && (chars[j - 1].is_ascii_alphanumeric() || chars[j - 1] == '_') {
                        j -= 1;
                    }
                    if j < end {
                        let name: String = chars[j..end].iter().collect();
                        return Some((name, commas));
                    }
                    return None;
                }
                depth -= 1;
            }
            ',' if depth == 0 => commas += 1,
            _ => {}
        }
    }
    None
}

fn build_signature_help_json(state: &DocState, line0: usize, col0: usize) -> String {
    let Some((callee, active_param)) = find_enclosing_call(&state.text, line0, col0) else {
        return "null".to_string();
    };
    let sig_info = state.signatures.get(&callee).cloned().or_else(|| {
        let sig = builtin_sig(&callee)?;
        let ps: Vec<String> = sig.params.iter().map(|t| t.to_string()).collect();
        let label = format!("fn {}({}) -> {}", callee, ps.join(", "), sig.ret);
        let doc = builtin_hover(&callee).unwrap_or_default();
        Some(FnSignatureInfo { label, params: ps, doc })
    });
    let Some(info) = sig_info else {
        return "null".to_string();
    };
    let active = if info.params.is_empty() {
        0
    } else {
        active_param.min(info.params.len() - 1)
    };
    let params_json: Vec<String> = info
        .params
        .iter()
        .map(|p| format!("{{\"label\":{}}}", json_escape(p)))
        .collect();
    format!(
        "{{\"signatures\":[{{\"label\":{},\"documentation\":{{\"kind\":\"markdown\",\"value\":{}}},\"parameters\":[{}]}}],\"activeSignature\":0,\"activeParameter\":{}}}",
        json_escape(&info.label),
        json_escape(&info.doc),
        params_json.join(","),
        active
    )
}

fn valid_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_') && lookup_keyword(name).is_none()
}

fn token_at_pos<'a>(tokens: &'a [crate::token::Token], line0: usize, col0: usize) -> Option<&'a crate::token::Token> {
    let line1 = line0 + 1;
    let col1 = col0 + 1;
    tokens.iter().find(|t| {
        t.kind == TokenKind::Ident
            && t.span.line == line1
            && col1 >= t.span.col
            && col1 <= t.span.end_col.max(t.span.col)
    })
}

fn build_semantic_tokens_json(state: &DocState, filename: &str) -> String {
    let Ok(tokens) = Lexer::new(&state.text, filename).tokenize() else {
        return "{\"data\":[]}".to_string();
    };
    let mut data: Vec<u32> = Vec::new();
    let mut prev_line: usize = 0;
    let mut prev_col: usize = 0;

    for tok in &tokens {
        if tok.kind == TokenKind::Eof || tok.span.line != tok.span.end_line {
            continue;
        }
        let token_type: Option<u32> = match tok.kind {
            TokenKind::Fn
            | TokenKind::Let
            | TokenKind::Type
            | TokenKind::Enum
            | TokenKind::Extern
            | TokenKind::Match
            | TokenKind::Test
            | TokenKind::Import
            | TokenKind::Require
            | TokenKind::Ensure
            | TokenKind::If
            | TokenKind::Else
            | TokenKind::True
            | TokenKind::False => Some(0), // keyword
            TokenKind::Int | TokenKind::Float => Some(6), // number
            TokenKind::Str => Some(7), // string
            TokenKind::PipeOp
            | TokenKind::Arrow
            | TokenKind::FatArrow
            | TokenKind::Eq
            | TokenKind::Neq
            | TokenKind::Lt
            | TokenKind::Lte
            | TokenKind::Gt
            | TokenKind::Gte
            | TokenKind::And
            | TokenKind::Or
            | TokenKind::Plus
            | TokenKind::Minus
            | TokenKind::Star
            | TokenKind::Slash
            | TokenKind::Percent
            | TokenKind::Bang
            | TokenKind::Question => Some(8), // operator
            TokenKind::Ident => {
                if BUILTIN_TYPES.contains(&tok.lexeme.as_str()) || state.type_names.contains(&tok.lexeme) {
                    Some(1) // type
                } else if state.enum_names.contains(&tok.lexeme) {
                    Some(2) // enum
                } else if state.variant_names.contains(&tok.lexeme) {
                    Some(3) // enumMember
                } else if state.fn_names.contains(&tok.lexeme) || ALL_BUILTIN_NAMES.contains(&tok.lexeme.as_str()) {
                    Some(4) // function
                } else if state.param_names.contains(&tok.lexeme) {
                    Some(9) // parameter
                } else {
                    Some(5) // variable
                }
            }
            _ => None,
        };
        let Some(tt) = token_type else {
            continue;
        };
        let line0 = tok.span.line.saturating_sub(1);
        let col0 = tok.span.col.saturating_sub(1);
        let len = tok.span.end_col.saturating_sub(tok.span.col).max(tok.lexeme.chars().count());
        let delta_line = line0.saturating_sub(prev_line) as u32;
        let delta_start = if delta_line == 0 {
            col0.saturating_sub(prev_col) as u32
        } else {
            col0 as u32
        };
        data.push(delta_line);
        data.push(delta_start);
        data.push(len as u32);
        data.push(tt);
        data.push(0); // modifiers
        prev_line = line0;
        prev_col = col0;
    }

    let nums: Vec<String> = data.iter().map(|n| n.to_string()).collect();
    format!("{{\"data\":[{}]}}", nums.join(","))
}

// ==================== Main LSP Dispatch Loop ====================

pub fn handle_lsp_stream(reader: &mut impl BufRead, writer: &mut impl Write) {
    let mut docs: HashMap<String, DocState> = HashMap::new();

    while let Some(raw) = read_lsp_message(reader) {
        let Some(msg) = parse_json(&raw) else {
            continue;
        };
        let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let id = msg.get("id").map(|v| v.id_raw());

        match method {
            "initialize" => {
                let req_id = id.unwrap_or_else(|| "1".to_string());
                let legend: Vec<String> = SEMANTIC_TOKEN_LEGEND.iter().map(|t| json_escape(t)).collect();
                let caps = format!(
                    "{{\"textDocumentSync\":1,\"hoverProvider\":true,\"definitionProvider\":true,\"documentSymbolProvider\":true,\"codeActionProvider\":true,\"documentFormattingProvider\":true,\"completionProvider\":{{\"triggerCharacters\":[\".\",\"/\",\"\\\"\"]}},\"signatureHelpProvider\":{{\"triggerCharacters\":[\"(\",\",\"]}},\"renameProvider\":{{\"prepareProvider\":true}},\"semanticTokensProvider\":{{\"legend\":{{\"tokenTypes\":[{}],\"tokenModifiers\":[]}},\"full\":true}}}}",
                    legend.join(",")
                );
                let resp = format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"capabilities\":{},\"serverInfo\":{{\"name\":\"flow-lsp\",\"version\":{}}}}}}}",
                    req_id,
                    caps,
                    json_escape(env!("CARGO_PKG_VERSION"))
                );
                write_lsp_message(writer, &resp);
            }
            "textDocument/didOpen" => {
                let uri = msg.get("params").and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(|v| v.as_str());
                let text = msg.get("params").and_then(|p| p.get("textDocument")).and_then(|d| d.get("text")).and_then(|v| v.as_str());
                if let (Some(u), Some(t)) = (uri, text) {
                    let (state, notif) = analyze_doc(u, t);
                    docs.insert(u.to_string(), state);
                    write_lsp_message(writer, &notif);
                }
            }
            "textDocument/didChange" => {
                let uri = msg.get("params").and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(|v| v.as_str());
                let text = msg.get("params").and_then(|p| p.get("contentChanges")).and_then(|c| c.get_idx(0)).and_then(|e| e.get("text")).and_then(|v| v.as_str());
                if let (Some(u), Some(t)) = (uri, text) {
                    let (state, notif) = analyze_doc(u, t);
                    docs.insert(u.to_string(), state);
                    write_lsp_message(writer, &notif);
                }
            }
            "textDocument/didClose" => {
                if let Some(u) = msg.get("params").and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(|v| v.as_str()) {
                    docs.remove(u);
                }
            }
            "textDocument/hover" => {
                let req_id = id.unwrap_or_else(|| "null".to_string());
                let uri = msg.get("params").and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(|v| v.as_str());
                let line = msg.get("params").and_then(|p| p.get("position")).and_then(|pos| pos.get("line")).and_then(|v| v.as_usize());
                let col = msg.get("params").and_then(|p| p.get("position")).and_then(|pos| pos.get("character")).and_then(|v| v.as_usize());
                let result = match (uri.and_then(|u| docs.get(u)), line, col) {
                    (Some(state), Some(l), Some(c)) => word_at_position(&state.text, l, c)
                        .and_then(|w| state.hover_docs.get(&w).cloned().or_else(|| builtin_hover(&w)))
                        .map(|md| format!("{{\"contents\":{{\"kind\":\"markdown\",\"value\":{}}}}}", json_escape(&md)))
                        .unwrap_or_else(|| "null".to_string()),
                    _ => "null".to_string(),
                };
                write_lsp_message(writer, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}", req_id, result));
            }
            "textDocument/definition" => {
                let req_id = id.unwrap_or_else(|| "null".to_string());
                let uri = msg.get("params").and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(|v| v.as_str());
                let line = msg.get("params").and_then(|p| p.get("position")).and_then(|pos| pos.get("line")).and_then(|v| v.as_usize());
                let col = msg.get("params").and_then(|p| p.get("position")).and_then(|pos| pos.get("character")).and_then(|v| v.as_usize());
                let result = match (uri, uri.and_then(|u| docs.get(u)), line, col) {
                    (Some(u), Some(state), Some(l), Some(c)) => word_at_position(&state.text, l, c)
                        .and_then(|w| state.definitions.get(&w))
                        .map(|sp| {
                            let (sl, sc, el, ec) = span_to_range(Some(sp));
                            let target_uri = path_to_file_uri(&sp.file, u);
                            format!("{{\"uri\":{},\"range\":{}}}", json_escape(&target_uri), range_json(sl, sc, el, ec))
                        })
                        .unwrap_or_else(|| "null".to_string()),
                    _ => "null".to_string(),
                };
                write_lsp_message(writer, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}", req_id, result));
            }
            "textDocument/documentSymbol" => {
                let req_id = id.unwrap_or_else(|| "null".to_string());
                let uri = msg.get("params").and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(|v| v.as_str());
                let result = uri
                    .and_then(|u| docs.get(u))
                    .map(|s| s.symbols_json.as_str())
                    .unwrap_or("[]");
                write_lsp_message(writer, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}", req_id, result));
            }
            "textDocument/codeAction" => {
                let req_id = id.unwrap_or_else(|| "null".to_string());
                let uri = msg.get("params").and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(|v| v.as_str());
                let req_range = msg.get("params").and_then(|p| p.get("range")).and_then(|r| {
                    let s = r.get("start")?;
                    let e = r.get("end")?;
                    Some((
                        s.get("line")?.as_usize()?,
                        s.get("character")?.as_usize()?,
                        e.get("line")?.as_usize()?,
                        e.get("character")?.as_usize()?,
                    ))
                });
                let mut actions = Vec::new();
                if let (Some(u), Some(state)) = (uri, uri.and_then(|u| docs.get(u))) {
                    if let Some(err) = &state.last_error {
                        if let Some(repl) = &err.replacement {
                            let err_range = span_to_range(err.span.as_ref());
                            let overlaps = req_range.map(|rr| ranges_overlap(rr, err_range)).unwrap_or(true);
                            if overlaps {
                                let title = format!("Replace with `{}`", repl);
                                let edit = format!(
                                    "{{\"changes\":{{{}:[{{\"range\":{},\"newText\":{}}}]}}}}",
                                    json_escape(u),
                                    range_json(err_range.0, err_range.1, err_range.2, err_range.3),
                                    json_escape(repl)
                                );
                                actions.push(format!(
                                    "{{\"title\":{},\"kind\":\"quickfix\",\"isPreferred\":true,\"edit\":{}}}",
                                    json_escape(&title),
                                    edit
                                ));
                            }
                        }
                    }
                }
                write_lsp_message(
                    writer,
                    &format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":[{}]}}", req_id, actions.join(",")),
                );
            }
            "textDocument/formatting" => {
                let req_id = id.unwrap_or_else(|| "null".to_string());
                let uri = msg.get("params").and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(|v| v.as_str());
                let result = match uri.and_then(|u| docs.get(u)) {
                    Some(state) => {
                        let filename = uri.map(uri_to_filename).unwrap_or("<lsp>");
                        match Lexer::new(&state.text, filename).tokenize().and_then(|t| Parser::new(t).parse()) {
                            Ok(prog) => {
                                let formatted = format_program(&prog);
                                if formatted == state.text {
                                    "[]".to_string()
                                } else {
                                    let last_line = state.text.lines().count();
                                    let last_char = state.text.lines().last().map(|l| l.chars().count()).unwrap_or(0);
                                    format!(
                                        "[{{\"range\":{},\"newText\":{}}}]",
                                        range_json(0, 0, last_line, last_char),
                                        json_escape(&formatted)
                                    )
                                }
                            }
                            Err(_) => "[]".to_string(),
                        }
                    }
                    None => "[]".to_string(),
                };
                write_lsp_message(writer, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}", req_id, result));
            }
            "textDocument/completion" => {
                let req_id = id.unwrap_or_else(|| "null".to_string());
                let uri = msg.get("params").and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(|v| v.as_str());
                let line = msg.get("params").and_then(|p| p.get("position")).and_then(|pos| pos.get("line")).and_then(|v| v.as_usize());
                let col = msg.get("params").and_then(|p| p.get("position")).and_then(|pos| pos.get("character")).and_then(|v| v.as_usize());
                let result = match (uri.and_then(|u| docs.get(u)), line, col) {
                    (Some(state), Some(l), Some(c)) => build_completion_json(state, l, c),
                    _ => "[]".to_string(),
                };
                write_lsp_message(writer, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}", req_id, result));
            }
            "textDocument/signatureHelp" => {
                let req_id = id.unwrap_or_else(|| "null".to_string());
                let uri = msg.get("params").and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(|v| v.as_str());
                let line = msg.get("params").and_then(|p| p.get("position")).and_then(|pos| pos.get("line")).and_then(|v| v.as_usize());
                let col = msg.get("params").and_then(|p| p.get("position")).and_then(|pos| pos.get("character")).and_then(|v| v.as_usize());
                let result = match (uri.and_then(|u| docs.get(u)), line, col) {
                    (Some(state), Some(l), Some(c)) => build_signature_help_json(state, l, c),
                    _ => "null".to_string(),
                };
                write_lsp_message(writer, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}", req_id, result));
            }
            "textDocument/prepareRename" => {
                let req_id = id.unwrap_or_else(|| "null".to_string());
                let uri = msg.get("params").and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(|v| v.as_str());
                let line = msg.get("params").and_then(|p| p.get("position")).and_then(|pos| pos.get("line")).and_then(|v| v.as_usize());
                let col = msg.get("params").and_then(|p| p.get("position")).and_then(|pos| pos.get("character")).and_then(|v| v.as_usize());
                let result = match (uri, uri.and_then(|u| docs.get(u)), line, col) {
                    (Some(u), Some(state), Some(l), Some(c)) => {
                        match Lexer::new(&state.text, uri_to_filename(u)).tokenize() {
                            Ok(tokens) => match token_at_pos(&tokens, l, c) {
                                Some(tok) => {
                                    let (sl, sc, el, ec) = span_to_range(Some(&tok.span));
                                    format!("{{\"range\":{},\"placeholder\":{}}}", range_json(sl, sc, el, ec), json_escape(&tok.lexeme))
                                }
                                None => "null".to_string(),
                            },
                            Err(_) => "null".to_string(),
                        }
                    }
                    _ => "null".to_string(),
                };
                write_lsp_message(writer, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}", req_id, result));
            }
            "textDocument/rename" => {
                let req_id = id.unwrap_or_else(|| "null".to_string());
                let uri = msg.get("params").and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(|v| v.as_str());
                let line = msg.get("params").and_then(|p| p.get("position")).and_then(|pos| pos.get("line")).and_then(|v| v.as_usize());
                let col = msg.get("params").and_then(|p| p.get("position")).and_then(|pos| pos.get("character")).and_then(|v| v.as_usize());
                let new_name = msg.get("params").and_then(|p| p.get("newName")).and_then(|v| v.as_str());
                let result = match (uri, uri.and_then(|u| docs.get(u)), line, col, new_name) {
                    (Some(u), Some(state), Some(l), Some(c), Some(nn)) if valid_identifier(nn) => {
                        match Lexer::new(&state.text, uri_to_filename(u)).tokenize() {
                            Ok(tokens) => match token_at_pos(&tokens, l, c).map(|t| t.lexeme.clone()) {
                                Some(old_name) => {
                                    let edits: Vec<String> = tokens
                                        .iter()
                                        .filter(|t| t.kind == TokenKind::Ident && t.lexeme == old_name)
                                        .map(|t| {
                                            let (sl, sc, el, ec) = span_to_range(Some(&t.span));
                                            format!("{{\"range\":{},\"newText\":{}}}", range_json(sl, sc, el, ec), json_escape(nn))
                                        })
                                        .collect();
                                    format!("{{\"changes\":{{{}:[{}]}}}}", json_escape(u), edits.join(","))
                                }
                                None => "null".to_string(),
                            },
                            Err(_) => "null".to_string(),
                        }
                    }
                    _ => "null".to_string(),
                };
                write_lsp_message(writer, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}", req_id, result));
            }
            "textDocument/semanticTokens/full" => {
                let req_id = id.unwrap_or_else(|| "null".to_string());
                let uri = msg.get("params").and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(|v| v.as_str());
                let result = match (uri, uri.and_then(|u| docs.get(u))) {
                    (Some(u), Some(state)) => build_semantic_tokens_json(state, uri_to_filename(u)),
                    _ => "{\"data\":[]}".to_string(),
                };
                write_lsp_message(writer, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}", req_id, result));
            }
            "shutdown" => {
                let req_id = id.unwrap_or_else(|| "null".to_string());
                write_lsp_message(writer, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":null}}", req_id));
            }
            "exit" => break,
            _ => {
                // Reply with MethodNotFound only for requests (messages carrying an id).
                if let Some(req_id) = id {
                    write_lsp_message(
                        writer,
                        &format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":\"Method not found\"}}}}", req_id),
                    );
                }
            }
        }
    }
}

pub fn run_lsp_server() {
    let stdin = io::stdin();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut stdout = io::stdout();
    handle_lsp_stream(&mut reader, &mut stdout);
}
