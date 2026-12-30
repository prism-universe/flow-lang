//! Zero-dependency stdio JSON-RPC LSP server (`flow lsp`).
//! Supports live diagnostics, hover (types + contract proofs + capabilities),
//! go-to-definition, document symbols, Quick Fix code actions, and formatting.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};

use crate::ast::{Program, TopItem};
use crate::capabilities::{builtin_capability, collect_capability_details};
use crate::checker::TypeChecker;
use crate::error::{json_escape, FlowError, SourceSpan};
use crate::fmt::format_program;
use crate::lexer::Lexer;
use crate::loader::load_program;
use crate::parser::Parser;
use crate::stdlib::{builtin_sig, std_module_for_builtin};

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

#[derive(Default)]
struct DocState {
    text: String,
    last_error: Option<FlowError>,
    definitions: HashMap<String, SourceSpan>,
    hover_docs: HashMap<String, String>,
    symbols_json: String,
}

fn uri_to_filename(uri: &str) -> &str {
    uri.strip_prefix("file:///").or_else(|| uri.strip_prefix("file://")).unwrap_or(uri)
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

fn analyze_doc(uri: &str, text: &str) -> (DocState, String) {
    let filename = uri_to_filename(uri);
    let mut state = DocState {
        text: text.to_string(),
        last_error: None,
        definitions: HashMap::new(),
        hover_docs: HashMap::new(),
        symbols_json: "[]".to_string(),
    };

    // Always try parsing for outline symbols & definitions even if type-checking fails.
    let parsed_only = Lexer::new(text, filename).tokenize().and_then(|t| Parser::new(t).parse());
    if let Ok(ref prog) = parsed_only {
        state.symbols_json = build_symbols_json(prog);
        for item in &prog.items {
            match item {
                TopItem::Fn(f) => {
                    state.definitions.insert(f.name.clone(), f.span.clone());
                }
                TopItem::ExternFn(ext) => {
                    state.definitions.insert(ext.name.clone(), ext.span.clone());
                }
                TopItem::Type(td) => {
                    state.definitions.insert(td.name.clone(), td.span.clone());
                }
                TopItem::Enum(ed) => {
                    state.definitions.insert(ed.name.clone(), ed.span.clone());
                    for v in &ed.variants {
                        state.definitions.insert(v.name.clone(), v.span.clone());
                    }
                }
                TopItem::Let(l) => {
                    state.definitions.insert(l.name.clone(), l.span.clone());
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
                    let mut proofs_by_fn: HashMap<String, Vec<(&str, &str)>> = HashMap::new();
                    for p in &checker.contract_proofs {
                        proofs_by_fn.entry(p.fn_name.clone()).or_default().push((&p.kind, p.status));
                    }

                    for item in &prog.items {
                        match item {
                            TopItem::Fn(f) => {
                                if let Some((ptys, ret)) = checker.fn_sigs.get(&f.name) {
                                    let ps: Vec<String> = f
                                        .params
                                        .iter()
                                        .zip(ptys.iter())
                                        .map(|(p, t)| format!("{}: {}", p.name, t))
                                        .collect();
                                    let mut doc = format!("```flow\nfn {}({}) -> {}\n```", f.name, ps.join(", "), ret);
                                    if let Some(ps_list) = proofs_by_fn.get(&f.name) {
                                        let badges: Vec<String> = ps_list
                                            .iter()
                                            .map(|(k, st)| format!("`{}`: **{}**", k, st))
                                            .collect();
                                        doc.push_str(&format!("\n\nContracts: {}", badges.join(" | ")));
                                    }
                                    if !caps.is_empty() {
                                        doc.push_str(&format!("\n\nFile capabilities: `{}`", caps.join("`, `")));
                                    }
                                    state.hover_docs.insert(f.name.clone(), doc);
                                }
                            }
                            TopItem::ExternFn(ext) => {
                                if let Some((ptys, ret)) = checker.fn_sigs.get(&ext.name) {
                                    let ps: Vec<String> = ext
                                        .params
                                        .iter()
                                        .zip(ptys.iter())
                                        .map(|(p, t)| format!("{}: {}", p.name, t))
                                        .collect();
                                    let bind = ext.binding.as_deref().unwrap_or("host");
                                    let doc = format!(
                                        "```flow\nextern {:?} fn {}({}) -> {}\n```\n\nCapability: `ffi.call`",
                                        bind,
                                        ext.name,
                                        ps.join(", "),
                                        ret
                                    );
                                    state.hover_docs.insert(ext.name.clone(), doc);
                                }
                            }
                            TopItem::Type(td) => {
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
                let caps = "{\"textDocumentSync\":1,\"hoverProvider\":true,\"definitionProvider\":true,\"documentSymbolProvider\":true,\"codeActionProvider\":true,\"documentFormattingProvider\":true}";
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
                            format!("{{\"uri\":{},\"range\":{}}}", json_escape(u), range_json(sl, sc, el, ec))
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
