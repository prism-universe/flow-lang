//! Subprocess JSON bridge (`extern "cmd:..."`) with strict capability gating & type validation.

use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::rc::Rc;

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
        Value::Record { field_names, fields, .. } => {
            let parts: Vec<String> = field_names
                .iter()
                .zip(fields.iter())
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

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_json.as_bytes());
    }
    let output = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => return fail(format!("Failed waiting on extern '{}': {}", spec.name, e)),
    };
    if !output.status.success() {
        let err_text = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let msg = if err_text.is_empty() {
            format!("Extern '{}' exited with status {}", spec.name, output.status)
        } else {
            format!("Extern '{}' failed: {}", spec.name, err_text)
        };
        return fail(msg);
    }

    let stdout_text = String::from_utf8_lossy(&output.stdout).trim().to_string();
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
