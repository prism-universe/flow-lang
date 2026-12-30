//! Subprocess JSON bridge (`extern "cmd:..."`) with strict capability gating & type validation.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::capabilities::CapabilityPolicy;
use crate::error::{json_escape, FlowError, SourceSpan};
use crate::types::FlowType;
use crate::vm::Value;

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct ExternAdapterSpec {
    pub name: String,
    pub binding: Option<String>,
    pub param_types: Vec<FlowType>,
    pub ret_type: FlowType,
}

impl ExternAdapterSpec {
    pub fn target_id(&self) -> String {
        self.binding.clone().unwrap_or_else(|| format!("host:{}", self.name))
    }

    pub fn returns_result_str(&self) -> bool {
        matches!(
            &self.ret_type,
            FlowType::Enum { name, type_args }
                if name == "Result" && type_args.len() == 2 && type_args[1] == FlowType::Str
        )
    }
}

pub fn value_to_json(val: &Value) -> String {
    match val {
        Value::Unit => "null".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        Value::Str(s) => json_escape(s),
        Value::List(xs) => {
            let parts: Vec<String> = xs.iter().map(value_to_json).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Map(m) => {
            let parts: Vec<String> = m.iter().map(|(k, v)| format!("{}:{}", json_escape(k), value_to_json(v))).collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Record(r) => {
            let parts: Vec<String> = r.field_names
                .iter()
                .zip(r.fields.iter())
                .map(|(k, v)| format!("{}:{}", json_escape(k), value_to_json(v)))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Variant { tag_name, payload, .. } => {
            format!("{{\"tag\":{},\"payload\":{}}}", json_escape(tag_name), value_to_json(payload))
        }
        Value::Closure(_) | Value::Builtin(_) | Value::Extern(_) => "null".to_string(),
    }
}

pub fn call_extern(
    spec: &ExternAdapterSpec,
    args: &[Value],
    policy: &CapabilityPolicy,
    result_type_id: u16,
    span: &SourceSpan,
) -> Result<Value, FlowError> {
    let make_ok = |v: Value| Value::Variant {
        type_id: result_type_id,
        tag: 0,
        tag_name: Rc::from("Ok"),
        payload: Box::new(v),
    };
    let make_err = |msg: String| Value::Variant {
        type_id: result_type_id,
        tag: 1,
        tag_name: Rc::from("Err"),
        payload: Box::new(Value::Str(msg)),
    };
    let fail = |msg: String| -> Result<Value, FlowError> {
        if spec.returns_result_str() {
            Ok(make_err(msg))
        } else {
            Err(FlowError::new("RuntimeError", "R006", msg, Some(span.clone())))
        }
    };

    let target = spec.target_id();
    if let Some(denied) = policy.check_ffi(&target) {
        return fail(denied);
    }

    let Some(binding) = &spec.binding else {
        return fail(format!("Host function '{}' is not registered", spec.name));
    };
    let Some(cmd_str) = binding.strip_prefix("cmd:") else {
        return fail(format!("Unsupported extern binding scheme in native CLI: {:?}", binding));
    };

    let parts: Vec<&str> = cmd_str.split_whitespace().collect();
    if parts.is_empty() {
        return fail(format!("Empty command in extern binding {:?}", binding));
    }
    let payload_args: Vec<String> = args.iter().map(value_to_json).collect();
    let stdin_json = format!("[{}]", payload_args.join(","));

    let mut child = match Command::new(parts[0])
        .args(&parts[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return fail(format!("Failed spawning extern '{}': {}", spec.name, e)),
    };

    const DEFAULT_CMD_TIMEOUT_MS: u64 = 5_000;
    const MAX_EXTERN_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;
    let timeout_ms = std::env::var("FLOW_CMD_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_CMD_TIMEOUT_MS);
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_json.as_bytes());
    }
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || -> (Vec<u8>, bool) {
        let mut buf = Vec::new();
        if let Some(out) = stdout_pipe {
            let _ = out.take(MAX_EXTERN_OUTPUT_BYTES + 1).read_to_end(&mut buf);
        }
        let truncated = buf.len() as u64 > MAX_EXTERN_OUTPUT_BYTES;
        if truncated {
            buf.truncate(MAX_EXTERN_OUTPUT_BYTES as usize);
        }
        (buf, truncated)
    });
    let stderr_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(err) = stderr_pipe {
            let _ = err.take(64 * 1024).read_to_end(&mut buf);
        }
        buf
    });

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return fail(format!(
                        "Extern '{}' timed out after {} ms",
                        spec.name, timeout_ms
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return fail(format!("Failed waiting on extern '{}': {}", spec.name, e));
            }
        }
    };
    let (stdout_buf, stdout_truncated) = stdout_handle.join().unwrap_or_default();
    let stderr_buf = stderr_handle.join().unwrap_or_default();
    if stdout_truncated {
        return fail(format!(
            "Extern '{}' output exceeded {} byte limit",
            spec.name, MAX_EXTERN_OUTPUT_BYTES
        ));
    }
    if !status.success() {
        let err_text = String::from_utf8_lossy(&stderr_buf).trim().to_string();
        let msg = if err_text.is_empty() {
            format!("Extern '{}' exited with status {}", spec.name, status)
        } else {
            format!("Extern '{}' failed: {}", spec.name, err_text)
        };
        return fail(msg);
    }

    let stdout_text = String::from_utf8_lossy(&stdout_buf).trim().to_string();
    let expected_ty = if spec.returns_result_str() {
        match &spec.ret_type {
            FlowType::Enum { type_args, .. } => &type_args[0],
            _ => unreachable!(),
        }
    } else {
        &spec.ret_type
    };

    let parsed = match expected_ty {
        FlowType::Str => {
            // Accept either a JSON-quoted string or raw stdout text
            let s = if stdout_text.starts_with('"') && stdout_text.ends_with('"') {
                parse_json_str_literal(&stdout_text).unwrap_or_else(|| stdout_text.clone())
            } else {
                stdout_text.clone()
            };
            Value::Str(s)
        }
        FlowType::Int => match stdout_text.parse::<i64>() {
            Ok(n) => Value::Int(n),
            Err(_) => return fail(format!("Extern '{}' returned invalid Int: {:?}", spec.name, stdout_text)),
        },
        FlowType::Float => match stdout_text.parse::<f64>() {
            Ok(f) => Value::Float(f),
            Err(_) => return fail(format!("Extern '{}' returned invalid Float: {:?}", spec.name, stdout_text)),
        },
        FlowType::Bool => match stdout_text.as_str() {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => return fail(format!("Extern '{}' returned invalid Bool: {:?}", spec.name, stdout_text)),
        },
        FlowType::Unit => Value::Unit,
        _ => return fail(format!("Extern '{}' return type {} not yet supported by cmd: bridge", spec.name, expected_ty)),
    };

    let _ = HashMap::<String, Value>::new();
    if spec.returns_result_str() {
        Ok(make_ok(parsed))
    } else {
        Ok(parsed)
    }
}

fn parse_json_str_literal(s: &str) -> Option<String> {
    let mut chars = s.chars();
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    while let Some(c) = chars.next() {
        if c == '"' {
            return if chars.next().is_none() { Some(out) } else { None };
        }
        if c == '\\' {
            match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    None
}
