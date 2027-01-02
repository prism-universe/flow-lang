//! Standardized exit codes, JSON helpers, and color-aware human diagnostics.

use std::io::IsTerminal;
use std::process::ExitCode;

use flow::error::{json_escape, FlowError};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ColorMode {
    Auto,
    Always,
    Never,
}

impl ColorMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "auto" => Ok(Self::Auto),
            "always" => Ok(Self::Always),
            "never" => Ok(Self::Never),
            other => Err(format!("Invalid --color value '{}' (use auto, always, or never)", other)),
        }
    }

    pub fn enabled(self, stderr: bool) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Auto => {
                if std::env::var_os("NO_COLOR").is_some() {
                    return false;
                }
                if stderr {
                    std::io::stderr().is_terminal()
                } else {
                    std::io::stdout().is_terminal()
                }
            }
        }
    }
}

pub const EXIT_OK: u8 = 0;
pub const EXIT_RUNTIME: u8 = 1;
pub const EXIT_USAGE: u8 = 2;
pub const EXIT_STATIC: u8 = 3;
pub const EXIT_POLICY: u8 = 4;
pub const EXIT_REPLAY: u8 = 5;

pub fn exit_code_for_error(err: &FlowError) -> ExitCode {
    if err.code == "R010" || err.kind == "ReplayError" {
        return ExitCode::from(EXIT_REPLAY);
    }
    if matches!(err.kind, "PolicyError" | "BytecodeError") {
        return ExitCode::from(EXIT_POLICY);
    }
    if err.code == "I001" || matches!(err.kind, "IOError" | "CliError") {
        return ExitCode::from(EXIT_USAGE);
    }
    if matches!(
        err.kind,
        "LexError" | "ParseError" | "ImportError" | "TypeError"
    ) {
        return ExitCode::from(EXIT_STATIC);
    }
    if err.kind == "ContractViolation" {
        // Static contract violations carry a source span from contracts.rs during compile-time checking.
        // Runtime violations also carry spans, so distinguish by message prefix when available.
        if err.message.starts_with("Static contract") || err.message.contains("provably violates") {
            return ExitCode::from(EXIT_STATIC);
        }
    }
    ExitCode::from(EXIT_RUNTIME)
}

pub fn exit_code_for_static_error(err: &FlowError) -> ExitCode {
    if err.kind == "ContractViolation" {
        return ExitCode::from(EXIT_STATIC);
    }
    exit_code_for_error(err)
}

pub fn json_str_array(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| json_escape(s)).collect();
    format!("[{}]", inner.join(", "))
}

pub fn paint(code: &str, text: &str, enabled: bool) -> String {
    if enabled {
        format!("\x1b[{}m{}\x1b[0m", code, text)
    } else {
        text.to_string()
    }
}

pub fn bold(text: &str, enabled: bool) -> String { paint("1", text, enabled) }
pub fn dim(text: &str, enabled: bool) -> String { paint("2", text, enabled) }
pub fn cyan(text: &str, enabled: bool) -> String { paint("36", text, enabled) }
pub fn green(text: &str, enabled: bool) -> String { paint("32", text, enabled) }
pub fn yellow(text: &str, enabled: bool) -> String { paint("33", text, enabled) }
pub fn red(text: &str, enabled: bool) -> String { paint("31", text, enabled) }

pub fn print_err(err: &FlowError, source: Option<&str>, as_json: bool) {
    if as_json {
        eprintln!("{{\"ok\":false,\"error\":{}}}", err.to_json());
    } else {
        let raw = err.format_human(source);
        if ColorMode::Auto.enabled(true) {
            let tag = format!("[{}]", err.code);
            eprintln!("{}", raw.replacen(&tag, &red(&bold(&tag, true), true), 1));
        } else {
            eprintln!("{}", raw);
        }
    }
}
