//! Minimal zero-dependency stdio JSON-RPC LSP server (`flow lsp`).

use std::io::{self, BufRead, Write};

use crate::checker::TypeChecker;
use crate::error::json_escape;
use crate::loader::load_program;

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

fn extract_json_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\":", key);
    let idx = json.find(&needle)?;
    let rest = json[idx + needle.len()..].trim_start();
    if rest.starts_with('"') {
        let mut chars = rest[1..].chars();
        let mut out = String::new();
        while let Some(c) = chars.next() {
            if c == '"' {
                return Some(out);
            }
            if c == '\\' {
                match chars.next()? {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            } else {
                out.push(c);
            }
        }
        None
    } else {
        let end = rest.find(|c: char| matches!(c, ',' | '}' | ']')).unwrap_or(rest.len());
        Some(rest[..end].trim().to_string())
    }
}

fn publish_diagnostics(out: &mut impl Write, uri: &str, text: &str) {
    let filename = uri.strip_prefix("file:///").unwrap_or(uri);
    let diag_json = match load_program(text, filename).and_then(|prog| {
        let mut checker = TypeChecker::new();
        checker.check(&prog)
    }) {
        Ok(()) => "[]".to_string(),
        Err(err) => {
            let (sl, sc, el, ec) = match &err.span {
                Some(s) => (
                    s.line.saturating_sub(1),
                    s.col.saturating_sub(1),
                    s.end_line.saturating_sub(1),
                    s.end_col.saturating_sub(1).max(s.col),
                ),
                None => (0, 0, 0, 1),
            };
            let msg = match &err.hint {
                Some(h) => format!("[{}] {} (hint: {})", err.code, err.message, h),
                None => format!("[{}] {}", err.code, err.message),
            };
            format!(
                "[{{\"range\":{{\"start\":{{\"line\":{},\"character\":{}}},\"end\":{{\"line\":{},\"character\":{}}}}},\"severity\":1,\"source\":\"flow\",\"message\":{}}}]",
                sl,
                sc,
                el,
                ec,
                json_escape(&msg)
            )
        }
    };
    let notif = format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{{\"uri\":{},\"diagnostics\":{}}}}}",
        json_escape(uri),
        diag_json
    );
    write_lsp_message(out, &notif);
}

pub fn run_lsp_server() {
    let stdin = io::stdin();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut stdout = io::stdout();

    while let Some(msg) = read_lsp_message(&mut reader) {
        let method = extract_json_field(&msg, "method").unwrap_or_default();
        match method.as_str() {
            "initialize" => {
                let id = extract_json_field(&msg, "id").unwrap_or_else(|| "1".to_string());
                let resp = format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"capabilities\":{{\"textDocumentSync\":1}}}}}}",
                    id
                );
                write_lsp_message(&mut stdout, &resp);
            }
            "textDocument/didOpen" | "textDocument/didChange" => {
                if let (Some(uri), Some(text)) = (extract_json_field(&msg, "uri"), extract_json_field(&msg, "text")) {
                    publish_diagnostics(&mut stdout, &uri, &text);
                }
            }
            "shutdown" => {
                let id = extract_json_field(&msg, "id").unwrap_or_else(|| "null".to_string());
                write_lsp_message(&mut stdout, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":null}}", id));
            }
            "exit" => break,
            _ => {}
        }
    }
}
