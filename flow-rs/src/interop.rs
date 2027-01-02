//! Hardened polyglot subprocess bridge (`extern "cmd:..."`, `cmd-raw:`, `cmd-worker:`)
//! with quote-safe argv, stripped environment, threaded stdin/stdout/stderr, timeout & size caps,
//! strict recursive JSON type validation, and persistent NDJSON worker pooling.

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::rc::Rc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::capabilities::CapabilityPolicy;
use crate::error::{json_escape, FlowError, SourceSpan};
use crate::stdlib::{parse_json, JsonVal};
use crate::types::FlowType;
use crate::vm::{RecordData, Value};

pub const MAX_EXTERN_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_EXTERN_STDERR_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone)]
pub struct ExternAdapterSpec {
    pub name: String,
    pub binding: Option<String>,
    pub param_types: Vec<FlowType>,
    pub ret_type: FlowType,
    /// Optional argv override from `flow.toml` (`[extern.<name>]`).
    pub argv_override: Option<Vec<String>>,
    /// When true, reuse a persistent NDJSON child process across calls.
    pub persistent: bool,
    /// Optional per-extern timeout override (ms).
    pub timeout_ms: Option<u64>,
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

    fn effective_timeout_ms(&self, policy: &CapabilityPolicy) -> u64 {
        if let Some(ms) = self.timeout_ms {
            if ms > 0 {
                return ms;
            }
        }
        if let Ok(raw) = std::env::var("FLOW_CMD_TIMEOUT_MS") {
            if let Ok(ms) = raw.parse::<u64>() {
                if ms > 0 {
                    return ms;
                }
            }
        }
        if policy.cmd_timeout_ms > 0 { policy.cmd_timeout_ms } else { 5_000 }
    }
}

/// Quote-aware argv splitter handling single and double quotes without invoking a shell.
pub fn split_cmd_argv(cmd_str: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = cmd_str.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else if q == '"' && ch == '\\' {
                    if let Some(&next) = chars.peek() {
                        if next == '"' || next == '\\' {
                            cur.push(chars.next().unwrap());
                        } else {
                            cur.push(ch);
                        }
                    } else {
                        cur.push(ch);
                    }
                } else {
                    cur.push(ch);
                }
            }
            None => {
                if ch.is_whitespace() {
                    if in_token {
                        args.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                } else if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    in_token = true;
                } else {
                    cur.push(ch);
                    in_token = true;
                }
            }
        }
    }
    if let Some(q) = quote {
        return Err(format!("Unclosed quote ({}) in extern command {:?}", q, cmd_str));
    }
    if in_token {
        args.push(cur);
    }
    if args.is_empty() {
        return Err(format!("Empty command in extern binding {:?}", cmd_str));
    }
    Ok(args)
}

/// Minimal safe environment variables forwarded to subprocess workers after `env_clear()`.
fn configure_sandboxed_env(cmd: &mut Command, policy: &CapabilityPolicy) {
    if policy.allow_all_env() {
        return;
    }
    cmd.env_clear();
    const ESSENTIALS: &[&str] = &[
        "PATH",
        "SYSTEMROOT",
        "SystemRoot",
        "PATHEXT",
        "COMSPEC",
        "TEMP",
        "TMP",
        "HOME",
        "USERPROFILE",
        "LANG",
        "LC_ALL",
        "PYTHONUTF8",
        "PYTHONIOENCODING",
    ];
    for key in ESSENTIALS {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    if policy.env_allowed {
        for key in &policy.env_keys {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }
    }
}

/// Strict JSON serializer: rejects non-finite floats (`NaN`, `Infinity`) instead of emitting invalid JSON.
pub fn value_to_json_strict(val: &Value) -> Result<String, String> {
    Ok(match val {
        Value::Unit => "null".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => {
            if !f.is_finite() {
                return Err(format!("Non-finite Float ({}) cannot cross JSON boundary", f));
            }
            f.to_string()
        }
        Value::Str(s) => json_escape(s),
        Value::List(xs) => {
            let mut parts = Vec::with_capacity(xs.len());
            for x in xs {
                parts.push(value_to_json_strict(x)?);
            }
            format!("[{}]", parts.join(","))
        }
        Value::Map(m) => {
            let mut parts = Vec::with_capacity(m.len());
            for (k, v) in m {
                parts.push(format!("{}:{}", json_escape(k), value_to_json_strict(v)?));
            }
            format!("{{{}}}", parts.join(","))
        }
        Value::Record(r) => {
            let mut parts = Vec::with_capacity(r.fields.len());
            for (k, v) in r.field_names.iter().zip(r.fields.iter()) {
                parts.push(format!("{}:{}", json_escape(k), value_to_json_strict(v)?));
            }
            format!("{{{}}}", parts.join(","))
        }
        Value::Variant { tag_name, payload, .. } => {
            format!("{{\"tag\":{},\"payload\":{}}}", json_escape(tag_name), value_to_json_strict(payload)?)
        }
        Value::Closure(_) | Value::Builtin(_) | Value::Extern(_) => {
            return Err("Functions/closures cannot cross JSON extern boundary".to_string());
        }
    })
}

#[allow(dead_code)]
pub fn value_to_json(val: &Value) -> String {
    value_to_json_strict(val).unwrap_or_else(|_| "null".to_string())
}

/// Strictly validates and converts a parsed `JsonVal` against a declared `FlowType`.
pub fn json_to_value(
    jv: &JsonVal,
    expected: &FlowType,
    record_fields: &HashMap<String, HashMap<String, FlowType>>,
    result_type_id: u16,
) -> Result<Value, String> {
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

    match expected {
        FlowType::Unit => match jv {
            JsonVal::Null => Ok(Value::Unit),
            _ => Err("Expected JSON null for Flow Unit".to_string()),
        },
        FlowType::Bool => match jv {
            JsonVal::Bool(b) => Ok(Value::Bool(*b)),
            _ => Err("Expected JSON boolean for Flow Bool".to_string()),
        },
        FlowType::Int => match jv {
            JsonVal::Int(i) => Ok(Value::Int(*i)),
            _ => Err("Expected exact JSON integer for Flow Int (not bool/float/string)".to_string()),
        },
        FlowType::Float => match jv {
            JsonVal::Float(f) if f.is_finite() => Ok(Value::Float(*f)),
            JsonVal::Int(i) => Ok(Value::Float(*i as f64)),
            JsonVal::Float(f) => Err(format!("Non-finite JSON float: {}", f)),
            _ => Err("Expected finite JSON number for Flow Float".to_string()),
        },
        FlowType::Str => match jv {
            JsonVal::Str(s) => Ok(Value::Str(s.clone())),
            _ => Err("Expected JSON string for Flow String".to_string()),
        },
        FlowType::List(el_ty) => match jv {
            JsonVal::Arr(xs) => {
                let mut out = Vec::with_capacity(xs.len());
                for x in xs {
                    out.push(json_to_value(x, el_ty, record_fields, result_type_id)?);
                }
                Ok(Value::List(out))
            }
            _ => Err(format!("Expected JSON array for {}", expected)),
        },
        FlowType::Map(val_ty) => match jv {
            JsonVal::Obj(obj) => {
                let mut map = BTreeMap::new();
                for (k, v) in obj {
                    map.insert(k.clone(), json_to_value(v, val_ty, record_fields, result_type_id)?);
                }
                Ok(Value::Map(map))
            }
            _ => Err(format!("Expected JSON object for {}", expected)),
        },
        FlowType::Record(rname) => {
            let schema = record_fields
                .get(rname)
                .ok_or_else(|| format!("Unknown record schema '{}' at JSON boundary", rname))?;
            let JsonVal::Obj(obj) = jv else {
                return Err(format!("Expected JSON object for record '{}'", rname));
            };
            for k in obj.keys() {
                if !schema.contains_key(k) {
                    return Err(format!("Unexpected field '{}' in JSON for record '{}'", k, rname));
                }
            }
            let mut fnames: Vec<String> = schema.keys().cloned().collect();
            fnames.sort();
            let mut fields = Vec::with_capacity(fnames.len());
            for fname in &fnames {
                let raw = obj
                    .get(fname)
                    .ok_or_else(|| format!("Missing field '{}' in JSON for record '{}'", fname, rname))?;
                fields.push(json_to_value(raw, &schema[fname], record_fields, result_type_id)?);
            }
            let mut rec_names: Vec<&String> = record_fields.keys().collect();
            rec_names.sort();
            let type_id = rec_names.iter().position(|n| *n == rname).unwrap_or(0) as u32;
            Ok(Value::Record(Box::new(RecordData {
                type_id,
                type_name: Rc::from(rname.as_str()),
                field_names: Rc::from(fnames),
                fields,
            })))
        }
        FlowType::RecordInst { name, .. } => {
            Err(format!("Generic record '{}' cannot be decoded across the JSON boundary yet", name))
        }
        FlowType::Enum { name, type_args } if name == "Result" && type_args.len() == 2 && type_args[1] == FlowType::Str => {
            if let JsonVal::Obj(obj) = jv {
                if obj.len() == 1 {
                    if let Some(ok_v) = obj.get("Ok") {
                        return Ok(make_ok(json_to_value(ok_v, &type_args[0], record_fields, result_type_id)?));
                    }
                    if let Some(err_v) = obj.get("Err") {
                        let msg = match err_v {
                            JsonVal::Str(s) => s.clone(),
                            _ => return Err("Expected string inside {\"Err\": ...}".to_string()),
                        };
                        return Ok(make_err(msg));
                    }
                }
                if let (Some(JsonVal::Str(tag)), Some(payload)) = (obj.get("tag"), obj.get("payload")) {
                    if tag == "Ok" {
                        return Ok(make_ok(json_to_value(payload, &type_args[0], record_fields, result_type_id)?));
                    } else if tag == "Err" {
                        let msg = match payload {
                            JsonVal::Str(s) => s.clone(),
                            _ => return Err("Expected string payload for Err variant".to_string()),
                        };
                        return Ok(make_err(msg));
                    }
                }
            }
            Ok(make_ok(json_to_value(jv, &type_args[0], record_fields, result_type_id)?))
        }
        other => Err(format!("Type {} is not supported across JSON extern boundary", other)),
    }
}

// ==================== Persistent NDJSON Worker Pool ====================

struct PersistentWorker {
    child: Child,
    stdin: ChildStdin,
    rx: mpsc::Receiver<Result<String, String>>,
    next_id: u64,
}

impl PersistentWorker {
    fn spawn(argv: &[String], policy: &CapabilityPolicy) -> Result<Self, String> {
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        configure_sandboxed_env(&mut cmd, policy);
        let mut child = cmd.spawn().map_err(|e| format!("Failed spawning worker '{}': {}", argv[0], e))?;
        let stdin = child.stdin.take().ok_or_else(|| "Failed opening worker stdin".to_string())?;
        let stdout: ChildStdout = child.stdout.take().ok_or_else(|| "Failed opening worker stdout".to_string())?;
        let stderr = child.stderr.take();
        // Drain stderr so worker cannot block writing diagnostics.
        if let Some(err) = stderr {
            std::thread::spawn(move || {
                let mut sink = std::io::sink();
                let _ = std::io::copy(&mut err.take(256 * 1024), &mut sink);
            });
        }
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = Vec::new();
                match reader.by_ref().take((MAX_EXTERN_OUTPUT_BYTES + 1) as u64).read_until(b'\n', &mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if line.len() > MAX_EXTERN_OUTPUT_BYTES {
                            let _ = tx.send(Err(format!("Worker response exceeded {} byte limit", MAX_EXTERN_OUTPUT_BYTES)));
                            break;
                        }
                        let text = String::from_utf8_lossy(&line).trim().to_string();
                        if !text.is_empty() && tx.send(Ok(text)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(format!("Worker read error: {}", e)));
                        break;
                    }
                }
            }
        });
        Ok(Self { child, stdin, rx, next_id: 1 })
    }

    fn request(&mut self, args_json: &str, timeout_ms: u64) -> Result<String, String> {
        let id = self.next_id;
        self.next_id += 1;
        let line = format!("{{\"id\":{},\"args\":{}}}\n", id, args_json);
        self.stdin
            .write_all(line.as_bytes())
            .and_then(|_| self.stdin.flush())
            .map_err(|e| format!("Failed writing to worker: {}", e))?;
        let resp_line = self
            .rx
            .recv_timeout(Duration::from_millis(timeout_ms))
            .map_err(|_| format!("Worker timed out after {} ms", timeout_ms))??;
        let jv = parse_json(&resp_line).map_err(|e| format!("Invalid worker JSON response: {}", e))?;
        let JsonVal::Obj(obj) = jv else {
            return Err("Worker response must be a JSON object".to_string());
        };
        match obj.get("id") {
            Some(JsonVal::Int(rid)) if *rid as u64 == id => {}
            _ => return Err(format!("Worker response id mismatch (expected {})", id)),
        }
        match obj.get("ok") {
            Some(JsonVal::Bool(true)) => {
                // Re-serialize value? Better: return raw line to caller to avoid double parsing!
                Ok(resp_line)
            }
            Some(JsonVal::Bool(false)) => {
                let msg = match obj.get("error") {
                    Some(JsonVal::Str(s)) => s.clone(),
                    _ => "Worker returned ok:false".to_string(),
                };
                Err(msg)
            }
            _ => Err("Worker response missing boolean 'ok' field".to_string()),
        }
    }

    fn shutdown(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for PersistentWorker {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Default)]
pub struct WorkerPool {
    workers: HashMap<String, PersistentWorker>,
}

impl WorkerPool {
    pub fn call(
        &mut self,
        key: &str,
        argv: &[String],
        args_json: &str,
        policy: &CapabilityPolicy,
        timeout_ms: u64,
    ) -> Result<JsonVal, String> {
        if !self.workers.contains_key(key) {
            let w = PersistentWorker::spawn(argv, policy)?;
            self.workers.insert(key.to_string(), w);
        }
        let resp_res = self.workers.get_mut(key).unwrap().request(args_json, timeout_ms);
        match resp_res {
            Ok(line) => {
                let JsonVal::Obj(mut obj) = parse_json(&line)? else {
                    return Err("Worker response must be a JSON object".to_string());
                };
                obj.remove("value").ok_or_else(|| "Worker response missing 'value' field".to_string())
            }
            Err(e) => {
                // Kill and evict broken/timed-out worker so the next call respawns cleanly.
                if let Some(mut dead) = self.workers.remove(key) {
                    dead.shutdown();
                }
                Err(e)
            }
        }
    }
}

/// Executes a one-shot subprocess with threaded stdin/stdout/stderr, `env_clear()`, and timeout.
fn run_oneshot(
    argv: &[String],
    stdin_bytes: Vec<u8>,
    policy: &CapabilityPolicy,
    timeout_ms: u64,
    spec_name: &str,
) -> Result<String, String> {
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_sandboxed_env(&mut cmd, policy);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed spawning extern '{}': {}", spec_name, e))?;

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);

    // Threaded stdin writer prevents >64 KB pipe deadlocks when workers write while reading.
    let stdin_pipe = child.stdin.take();
    let stdin_handle = std::thread::spawn(move || {
        if let Some(mut sin) = stdin_pipe {
            let _ = sin.write_all(&stdin_bytes);
            let _ = sin.flush();
        }
    });

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || -> (Vec<u8>, bool) {
        let mut buf = Vec::new();
        if let Some(out) = stdout_pipe {
            let _ = out.take((MAX_EXTERN_OUTPUT_BYTES + 1) as u64).read_to_end(&mut buf);
        }
        let truncated = buf.len() > MAX_EXTERN_OUTPUT_BYTES;
        if truncated {
            buf.truncate(MAX_EXTERN_OUTPUT_BYTES);
        }
        (buf, truncated)
    });
    let stderr_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(err) = stderr_pipe {
            let _ = err.take(MAX_EXTERN_STDERR_BYTES).read_to_end(&mut buf);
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
                    let _ = stdin_handle.join();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!("Extern '{}' timed out after {} ms", spec_name, timeout_ms));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdin_handle.join();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("Failed waiting on extern '{}': {}", spec_name, e));
            }
        }
    };
    let _ = stdin_handle.join();
    let (stdout_buf, stdout_truncated) = stdout_handle.join().unwrap_or_default();
    let stderr_buf = stderr_handle.join().unwrap_or_default();
    if stdout_truncated {
        return Err(format!("Extern '{}' output exceeded {} byte limit", spec_name, MAX_EXTERN_OUTPUT_BYTES));
    }
    if !status.success() {
        let err_text = String::from_utf8_lossy(&stderr_buf).trim().to_string();
        return if err_text.is_empty() {
            Err(format!("Extern '{}' exited with status {}", spec_name, status))
        } else {
            Err(format!("Extern '{}' failed: {}", spec_name, err_text))
        };
    }
    Ok(String::from_utf8_lossy(&stdout_buf).trim().to_string())
}

pub fn call_extern(
    spec: &ExternAdapterSpec,
    args: &[Value],
    policy: &CapabilityPolicy,
    record_fields: &HashMap<String, HashMap<String, FlowType>>,
    workers: &mut WorkerPool,
    result_type_id: u16,
    span: &SourceSpan,
) -> Result<Value, FlowError> {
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

    let (is_raw, is_worker, argv) = if let Some(ref ov) = spec.argv_override {
        if ov.is_empty() {
            return fail(format!("Empty cmd override for extern '{}'", spec.name));
        }
        (false, spec.persistent, ov.clone())
    } else {
        let Some(binding) = &spec.binding else {
            return fail(format!("Host function '{}' is not registered", spec.name));
        };
        if let Some(cmd_str) = binding.strip_prefix("cmd-worker:") {
            match split_cmd_argv(cmd_str) {
                Ok(a) => (false, true, a),
                Err(e) => return fail(e),
            }
        } else if let Some(cmd_str) = binding.strip_prefix("cmd-raw:") {
            match split_cmd_argv(cmd_str) {
                Ok(a) => (true, false, a),
                Err(e) => return fail(e),
            }
        } else if let Some(cmd_str) = binding.strip_prefix("cmd:") {
            match split_cmd_argv(cmd_str) {
                Ok(a) => (false, spec.persistent, a),
                Err(e) => return fail(e),
            }
        } else {
            return fail(format!("Unsupported extern binding scheme in native CLI: {:?}", binding));
        }
    };

    let mut payload_args = Vec::with_capacity(args.len());
    for a in args {
        match value_to_json_strict(a) {
            Ok(s) => payload_args.push(s),
            Err(e) => return fail(format!("Extern '{}' argument error: {}", spec.name, e)),
        }
    }
    let args_json = format!("[{}]", payload_args.join(","));
    let timeout_ms = spec.effective_timeout_ms(policy);

    if is_worker {
        let jv = match workers.call(&target, &argv, &args_json, policy, timeout_ms) {
            Ok(v) => v,
            Err(e) => return fail(format!("Extern '{}' worker error: {}", spec.name, e)),
        };
        return match json_to_value(&jv, &spec.ret_type, record_fields, result_type_id) {
            Ok(v) => Ok(v),
            Err(e) => fail(format!("Extern '{}' return type error: {}", spec.name, e)),
        };
    }

    let stdout_text = match run_oneshot(&argv, args_json.into_bytes(), policy, timeout_ms, &spec.name) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };

    if is_raw {
        let raw_ty = if spec.returns_result_str() {
            match &spec.ret_type {
                FlowType::Enum { type_args, .. } => &type_args[0],
                _ => unreachable!(),
            }
        } else {
            &spec.ret_type
        };
        if *raw_ty != FlowType::Str {
            return fail(format!("cmd-raw: binding for '{}' must return String or Result<String, String>", spec.name));
        }
        let val = Value::Str(stdout_text);
        return if spec.returns_result_str() {
            Ok(Value::Variant {
                type_id: result_type_id,
                tag: 0,
                tag_name: Rc::from("Ok"),
                payload: Box::new(val),
            })
        } else {
            Ok(val)
        };
    }

    // Strict JSON decoding using hardened stdlib::parse_json (MAX_JSON_DEPTH = 64 + UTF-16 surrogates).
    let jv = match parse_json(&stdout_text) {
        Ok(v) => v,
        Err(e) => {
            // Backwards compatibility: if a legacy cmd: script returns a bare unquoted string for String/Result<String, String>,
            // only accept it when the output does NOT look like malformed JSON ({, [, ", true/false/null, digits).
            let ret_inner = if spec.returns_result_str() {
                match &spec.ret_type {
                    FlowType::Enum { type_args, .. } => &type_args[0],
                    _ => unreachable!(),
                }
            } else {
                &spec.ret_type
            };
            let looks_like_json = stdout_text
                .chars()
                .next()
                .map(|c| matches!(c, '{' | '[' | '"' | '-' | '0'..='9'))
                .unwrap_or(false);
            if *ret_inner == FlowType::Str && !looks_like_json {
                JsonVal::Str(stdout_text)
            } else {
                return fail(format!("Extern '{}' returned invalid JSON ({}): {:?}", spec.name, e, stdout_text));
            }
        }
    };

    match json_to_value(&jv, &spec.ret_type, record_fields, result_type_id) {
        Ok(v) => Ok(v),
        Err(e) => fail(format!("Extern '{}' return type error: {}", spec.name, e)),
    }
}

/// Validates record `require` invariants recursively on values decoded across an `extern` boundary.
pub fn validate_record_invariants(
    val: &Value,
    invariants: &HashMap<String, Vec<crate::ast::Contract>>,
) -> Result<(), String> {
    if invariants.is_empty() {
        return Ok(());
    }
    match val {
        Value::Record(r) => {
            if let Some(invs) = invariants.get(r.type_name.as_ref()) {
                let mut env = HashMap::new();
                for (fname, fval) in r.field_names.iter().zip(r.fields.iter()) {
                    let sv = match fval {
                        Value::Int(i) => crate::contracts::StaticVal::Int(*i),
                        Value::Float(f) => crate::contracts::StaticVal::Float(*f),
                        Value::Bool(b) => crate::contracts::StaticVal::Bool(*b),
                        Value::Str(s) => crate::contracts::StaticVal::Str(s.clone()),
                        _ => crate::contracts::StaticVal::Unknown,
                    };
                    if sv != crate::contracts::StaticVal::Unknown {
                        env.insert(fname.clone(), sv);
                    }
                }
                for inv in invs {
                    if let crate::contracts::StaticVal::Bool(false) =
                        crate::contracts::try_eval_static(&inv.expr, &env)
                    {
                        return Err(format!(
                            "Record invariant failed on extern return for 'type {}'",
                            r.type_name
                        ));
                    }
                }
            }
            for fval in &r.fields {
                validate_record_invariants(fval, invariants)?;
            }
            Ok(())
        }
        Value::List(xs) => {
            for x in xs {
                validate_record_invariants(x, invariants)?;
            }
            Ok(())
        }
        Value::Map(m) => {
            for v in m.values() {
                validate_record_invariants(v, invariants)?;
            }
            Ok(())
        }
        Value::Variant { payload, .. } => validate_record_invariants(payload, invariants),
        _ => Ok(()),
    }
}
