//! Structured diagnostics for Flow (human snippet + JSON output).

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSpan {
    pub file: String,
    pub line: usize,
    pub col: usize,
    pub end_line: usize,
    pub end_col: usize,
}

impl SourceSpan {
    pub fn new(file: impl Into<String>, line: usize, col: usize, end_line: usize, end_col: usize) -> Self {
        Self {
            file: file.into(),
            line,
            col,
            end_line,
            end_col,
        }
    }

    pub fn merge(&self, end: &SourceSpan) -> Self {
        Self {
            file: self.file.clone(),
            line: self.line,
            col: self.col,
            end_line: end.end_line,
            end_col: end.end_col,
        }
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"file\":{},\"line\":{},\"col\":{},\"end_line\":{},\"end_col\":{}}}",
            json_escape(&self.file),
            self.line,
            self.col,
            self.end_line,
            self.end_col
        )
    }
}

#[derive(Debug, Clone)]
pub struct FlowError {
    pub kind: &'static str,
    pub code: &'static str,
    pub message: String,
    pub span: Option<SourceSpan>,
    pub hint: Option<String>,
    pub replacement: Option<String>,
}

impl FlowError {
    pub fn new(kind: &'static str, code: &'static str, message: impl Into<String>, span: Option<SourceSpan>) -> Self {
        Self {
            kind,
            code,
            message: message.into(),
            span,
            hint: None,
            replacement: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_replacement(mut self, replacement: impl Into<String>) -> Self {
        self.replacement = Some(replacement.into());
        self
    }

    pub fn to_json(&self) -> String {
        let span_json = match &self.span {
            Some(s) => s.to_json(),
            None => "null".to_string(),
        };
        let hint_json = match &self.hint {
            Some(h) => json_escape(h),
            None => "null".to_string(),
        };
        let repl_json = match &self.replacement {
            Some(r) => json_escape(r),
            None => "null".to_string(),
        };
        format!(
            "{{\"kind\":{},\"code\":{},\"message\":{},\"span\":{},\"hint\":{},\"replacement\":{}}}",
            json_escape(self.kind),
            json_escape(self.code),
            json_escape(&self.message),
            span_json,
            hint_json,
            repl_json
        )
    }

    pub fn format_human(&self, source: Option<&str>) -> String {
        let mut lines = Vec::new();
        let loc = match &self.span {
            Some(s) => format!("{}:{}:{}: ", s.file, s.line, s.col),
            None => String::new(),
        };
        lines.push(format!("{}[{}] {}: {}", loc, self.code, self.kind, self.message));
        if let (Some(src), Some(sp)) = (source, &self.span) {
            if sp.line >= 1 {
                if let Some(line_text) = src.lines().nth(sp.line - 1) {
                    let gutter = format!("{} | ", sp.line);
                    lines.push(format!("  {}{}", gutter, line_text));
                    let pad = gutter.len() + sp.col.saturating_sub(1);
                    let width = if sp.end_line == sp.line {
                        sp.end_col.saturating_sub(sp.col).max(1)
                    } else {
                        1
                    };
                    lines.push(format!("  {}{}", " ".repeat(pad), "^".repeat(width)));
                }
            }
        }
        if let Some(h) = &self.hint {
            lines.push(format!("  hint: {}", h));
        }
        lines.join("\n")
    }
}

impl fmt::Display for FlowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: {}", self.code, self.kind, self.message)
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
