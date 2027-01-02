//! High-speed flat-stack bytecode VM for Flow v0.5 (zero-clone Copy opcodes, dense records, fuel limit).

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Write;
use std::rc::Rc;

use crate::bytecode::{CodeObject, Constant, OpCode};
use crate::capabilities::CapabilityPolicy;
use crate::compiler::CompiledModule;
use crate::error::{FlowError, SourceSpan};
use crate::interop::{call_extern, value_to_json_strict, ExternAdapterSpec, WorkerPool};
use crate::stdlib::call_builtin;
use crate::trace::{TraceRecorder, TraceReplayer};
use crate::types::FlowType;

const MAX_MEMO_ENTRIES: usize = 4096;
const MAX_MEMO_KEY_BYTES: usize = 16_384;
pub const MAX_DRY_RUN_EVENTS: usize = 10_000;

#[derive(Debug, Clone, Default)]
pub struct MemoCache {
    map: HashMap<String, Value>,
    order: std::collections::VecDeque<String>,
}

fn encode_memo_val(v: &Value, out: &mut String) -> bool {
    if out.len() > MAX_MEMO_KEY_BYTES {
        return false;
    }
    match v {
        Value::Unit => out.push('U'),
        Value::Bool(b) => out.push(if *b { 'T' } else { 'F' }),
        Value::Int(i) => {
            out.push('I');
            out.push_str(&i.to_string());
            out.push(';');
        }
        Value::Float(f) => {
            if f.is_nan() {
                return false;
            }
            let bits = if *f == 0.0 { 0.0f64.to_bits() } else { f.to_bits() };
            out.push('D');
            out.push_str(&bits.to_string());
            out.push(';');
        }
        Value::Str(s) => {
            out.push('S');
            out.push_str(&s.len().to_string());
            out.push(':');
            out.push_str(s);
        }
        Value::List(xs) => {
            out.push('L');
            out.push_str(&xs.len().to_string());
            out.push('[');
            for x in xs {
                if !encode_memo_val(x, out) {
                    return false;
                }
            }
            out.push(']');
        }
        Value::Map(m) => {
            out.push('M');
            out.push_str(&m.len().to_string());
            out.push('{');
            for (k, val) in m {
                out.push_str(&k.len().to_string());
                out.push(':');
                out.push_str(k);
                out.push('=');
                if !encode_memo_val(val, out) {
                    return false;
                }
            }
            out.push('}');
        }
        Value::Record(r) => {
            out.push('R');
            out.push_str(&r.type_id.to_string());
            out.push('(');
            for f in &r.fields {
                if !encode_memo_val(f, out) {
                    return false;
                }
            }
            out.push(')');
        }
        Value::Variant { type_id, tag, payload, .. } => {
            out.push('V');
            out.push_str(&type_id.to_string());
            out.push(':');
            out.push_str(&tag.to_string());
            out.push('(');
            if !encode_memo_val(payload, out) {
                return false;
            }
            out.push(')');
        }
        Value::Closure(_) | Value::Builtin(_) | Value::Extern(_) => return false,
    }
    out.len() <= MAX_MEMO_KEY_BYTES
}

fn encode_memo_key(args: &[Value]) -> Option<String> {
    let mut out = String::with_capacity(64);
    out.push_str(&args.len().to_string());
    out.push('|');
    for a in args {
        if !encode_memo_val(a, &mut out) {
            return None;
        }
    }
    Some(out)
}

#[derive(Debug, Clone)]
pub struct Closure {
    pub code: Rc<CodeObject>,
    pub upvalues: Vec<Value>,
    pub memo: RefCell<Option<MemoCache>>,
}

#[derive(Debug, Clone)]
pub struct RecordData {
    pub type_id: u32,
    pub type_name: Rc<str>,
    pub field_names: Rc<[String]>,
    pub fields: Vec<Value>,
}

#[derive(Debug, Clone)]
pub enum Value {
    Int(i64),
    Float(f64),
    Str(String),
    Bool(bool),
    Unit,
    List(Vec<Value>),
    Map(std::collections::BTreeMap<String, Value>),
    Record(Box<RecordData>),
    Variant {
        type_id: u16,
        tag: u16,
        tag_name: Rc<str>,
        payload: Box<Value>,
    },
    Closure(Rc<Closure>),
    Builtin(String),
    Extern(Box<ExternAdapterSpec>),
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Value::Int(a), Value::Int(b)) => a == b,
            (Value::Float(a), Value::Float(b)) => a == b,
            (Value::Str(a), Value::Str(b)) => a == b,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Unit, Value::Unit) => true,
            (Value::List(a), Value::List(b)) => a == b,
            (Value::Map(a), Value::Map(b)) => a == b,
            (Value::Record(r1), Value::Record(r2)) => {
                r1.type_id == r2.type_id && r1.fields == r2.fields
            }
            (
                Value::Variant { type_id: t1, tag: g1, payload: p1, .. },
                Value::Variant { type_id: t2, tag: g2, payload: p2, .. },
            ) => t1 == t2 && g1 == g2 && p1 == p2,
            _ => false,
        }
    }
}

#[allow(dead_code)]
impl Value {
    pub fn ok(v: Value) -> Self {
        Value::Variant {
            type_id: 0, // Result is always enum id 0 (alphabetically before user enums? Set dynamically? Use helper tag!)
            tag: 0,
            tag_name: Rc::from("Ok"),
            payload: Box::new(v),
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Value::Variant {
            type_id: 0,
            tag: 1,
            tag_name: Rc::from("Err"),
            payload: Box::new(Value::Str(msg.into())),
        }
    }

    pub fn format_flow(&self) -> String {
        match self {
            Value::Unit => "()".to_string(),
            Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            Value::Int(i) => i.to_string(),
            Value::Float(f) => {
                if f.fract() == 0.0 && f.is_finite() {
                    format!("{:.1}", f)
                } else {
                    f.to_string()
                }
            }
            Value::Str(s) => s.clone(),
            Value::List(xs) => {
                let parts: Vec<String> = xs.iter().map(|v| v.format_flow()).collect();
                format!("[{}]", parts.join(", "))
            }
            Value::Map(m) => {
                let parts: Vec<String> = m.iter().map(|(k, v)| format!("{:?}: {}", k, v.format_flow())).collect();
                format!("{{{}}}", parts.join(", "))
            }
            Value::Record(r) => {
                let parts: Vec<String> = r.field_names
                    .iter()
                    .zip(r.fields.iter())
                    .map(|(k, v)| format!("{}: {}", k, v.format_flow()))
                    .collect();
                format!("{} {{ {} }}", r.type_name, parts.join(", "))
            }
            Value::Variant { tag_name, payload, .. } => {
                if matches!(payload.as_ref(), Value::Unit) {
                    tag_name.to_string()
                } else {
                    format!("{}({})", tag_name, payload.format_flow())
                }
            }
            Value::Closure(c) => format!("<fn {}>", c.code.name),
            Value::Builtin(n) => format!("<builtin {}>", n),
            Value::Extern(e) => format!("<extern {}>", e.name),
        }
    }
}

struct CallFrame {
    closure: Rc<Closure>,
    base: usize, // index into flat VM stack where local slot 0 lives
    ip: usize,
    call_span: Option<SourceSpan>,
    has_callee_slot: bool, // true when called via OpCode::Call (stack[base - 1] holds callee slot)
    entry_steps: u64,
}

struct SandboxFrame {
    frame_depth: usize,
    prev_policy: CapabilityPolicy,
    prev_max_alloc: u64,
    prev_remaining_steps: u64,
    entry_remaining: u64,
}

struct DryRunFrame {
    frame_depth: usize,
    prev_venv: Option<VirtualEnv>,
    entry_steps: u64,
}

pub type HostCallback = Rc<dyn Fn(&ExternAdapterSpec, &[Value], &SourceSpan) -> Result<Value, FlowError>>;

/// Deterministic in-memory virtual environment for isolated tests (`--virtual-env`) and `dry_run`.
#[derive(Debug, Clone, Default)]
pub struct VirtualEnv {
    pub fs: std::collections::BTreeMap<String, String>,
    pub env: std::collections::BTreeMap<String, String>,
    pub http: std::collections::BTreeMap<String, String>,
    pub tombstones: std::collections::BTreeSet<String>,
    pub dry_run_mode: bool,
    pub journal: Vec<String>,
}

impl VirtualEnv {
    pub fn record_journal(&mut self, entry_json: String) {
        if self.journal.len() < MAX_DRY_RUN_EVENTS {
            self.journal.push(entry_json);
        }
    }
}

pub struct FlowVM<'a> {
    pub stack: Vec<Value>,
    frames: Vec<CallFrame>,
    globals: Vec<Value>,
    pub policy: CapabilityPolicy,
    pub max_call_depth: usize,
    pub max_reentry_depth: usize,
    reentry_depth: usize,
    pub remaining_steps: u64,
    pub steps_executed: u64,
    pub max_alloc_bytes: u64,
    pub alloc_bytes: u64,
    #[cfg(not(target_arch = "wasm32"))]
    pub deadline: Option<std::time::Instant>,
    pub wasm_fuel: u64,
    pub wasm_max_mem_bytes: usize,
    pub result_type_id: u16,
    pub mock_clock_ms: Option<i64>,
    pub extern_specs: HashMap<String, ExternAdapterSpec>,
    pub host_fns: HashMap<String, HostCallback>,
    pub record_fields: HashMap<String, HashMap<String, FlowType>>,
    pub record_invariants: HashMap<String, Vec<crate::ast::Contract>>,
    pub recorder: Option<TraceRecorder>,
    pub replayer: Option<TraceReplayer>,
    pub virtual_env: Option<VirtualEnv>,
    pub snapshot_dir: Option<String>,
    pub update_snapshots: bool,
    sandbox_stack: Vec<SandboxFrame>,
    dry_run_stack: Vec<DryRunFrame>,
    workers: RefCell<WorkerPool>,
    #[cfg(feature = "sqlite")]
    pub sqlite_mem: Option<rusqlite::Connection>,
    pub stdout: &'a mut dyn Write,
}

impl<'a> FlowVM<'a> {
    pub fn new(policy: CapabilityPolicy, stdout: &'a mut dyn Write) -> Self {
        Self {
            stack: Vec::with_capacity(256),
            frames: Vec::with_capacity(64),
            globals: Vec::new(),
            policy,
            max_call_depth: 1000,
            max_reentry_depth: 24,
            reentry_depth: 0,
            remaining_steps: u64::MAX,
            steps_executed: 0,
            max_alloc_bytes: u64::MAX,
            alloc_bytes: 0,
            #[cfg(not(target_arch = "wasm32"))]
            deadline: None,
            wasm_fuel: 1_000_000,
            wasm_max_mem_bytes: 64 * 1024 * 1024,
            result_type_id: 0,
            mock_clock_ms: None,
            extern_specs: HashMap::new(),
            host_fns: HashMap::new(),
            record_fields: HashMap::new(),
            record_invariants: HashMap::new(),
            recorder: None,
            replayer: None,
            virtual_env: None,
            snapshot_dir: None,
            update_snapshots: false,
            sandbox_stack: Vec::new(),
            dry_run_stack: Vec::new(),
            workers: RefCell::new(WorkerPool::default()),
            #[cfg(feature = "sqlite")]
            sqlite_mem: None,
            stdout,
        }
    }

    pub fn set_max_mem_mb(&mut self, mb: u64) {
        self.max_alloc_bytes = mb.saturating_mul(1024 * 1024);
    }

    pub fn set_max_alloc_bytes(&mut self, bytes: u64) {
        self.max_alloc_bytes = bytes;
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn set_timeout_ms(&mut self, ms: u64) {
        if ms > 0 {
            self.deadline = Some(std::time::Instant::now() + std::time::Duration::from_millis(ms));
        }
    }

    #[cfg(target_arch = "wasm32")]
    pub fn set_timeout_ms(&mut self, _ms: u64) {}

    #[cold]
    #[inline(never)]
    fn charge_alloc_cold(&mut self, bytes: u64, span: &SourceSpan) -> Result<(), FlowError> {
        let next = self.alloc_bytes.saturating_add(bytes);
        if next > self.max_alloc_bytes {
            return Err(FlowError::new(
                "RuntimeError",
                "R008",
                format!(
                    "Memory allocation budget exceeded ({} > {} bytes)",
                    next, self.max_alloc_bytes
                ),
                Some(span.clone()),
            )
            .with_hint("Increase --max-mem-mb or reduce allocations in loops/recursion."));
        }
        self.alloc_bytes = next;
        Ok(())
    }

    #[inline]
    pub fn charge_alloc(&mut self, bytes: u64, span: &SourceSpan) -> Result<(), FlowError> {
        if self.max_alloc_bytes == u64::MAX {
            return Ok(());
        }
        self.charge_alloc_cold(bytes, span)
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cold]
    #[inline(never)]
    fn check_deadline_cold(&self, code: &CodeObject, ip: usize) -> Result<(), FlowError> {
        if let Some(dl) = self.deadline {
            if std::time::Instant::now() >= dl {
                let span = code.spans[ip].clone();
                return Err(FlowError::new(
                    "RuntimeError",
                    "R009",
                    "Wall-clock execution timeout exceeded (--timeout-ms)",
                    Some(span),
                )
                .with_hint("Increase --timeout-ms or optimize the script."));
            }
        }
        Ok(())
    }

    pub fn get_global(&self, slot: usize) -> Option<&Value> {
        self.globals.get(slot)
    }

    pub fn set_max_steps(&mut self, steps: u64) {
        self.remaining_steps = steps;
    }

    pub fn set_wasm_fuel(&mut self, fuel: u64) {
        self.wasm_fuel = fuel;
    }

    pub fn set_wasm_max_mem_bytes(&mut self, bytes: usize) {
        if bytes > 0 {
            self.wasm_max_mem_bytes = bytes;
        }
    }

    pub fn now_ms(&self) -> i64 {
        self.mock_clock_ms.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as i64
        })
    }

    #[inline]
    pub fn make_ok(&self, v: Value) -> Value {
        Value::Variant {
            type_id: self.result_type_id,
            tag: 0,
            tag_name: Rc::from("Ok"),
            payload: Box::new(v),
        }
    }

    #[inline]
    pub fn make_err(&self, msg: impl Into<String>) -> Value {
        Value::Variant {
            type_id: self.result_type_id,
            tag: 1,
            tag_name: Rc::from("Err"),
            payload: Box::new(Value::Str(msg.into())),
        }
    }

    /// Charges deterministic fuel steps (used by O(n) stdlib builtins so `ensure fuel <= N` stays honest).
    #[inline]
    pub fn charge_fuel(&mut self, steps: u64, span: &SourceSpan) -> Result<(), FlowError> {
        self.steps_executed = self.steps_executed.saturating_add(steps);
        if self.remaining_steps == u64::MAX {
            return Ok(());
        }
        if steps > self.remaining_steps {
            self.remaining_steps = 0;
            return Err(FlowError::new(
                "RuntimeError",
                "R007",
                "Execution budget exceeded (--max-steps)",
                Some(span.clone()),
            )
            .with_hint("Increase --max-steps or reduce input size."));
        }
        self.remaining_steps -= steps;
        Ok(())
    }

    pub fn is_dry_run(&self) -> bool {
        !self.dry_run_stack.is_empty()
    }

    fn unwind_scopes_to(&mut self, depth: usize) {
        while let Some(top) = self.sandbox_stack.last() {
            if top.frame_depth > depth {
                let sf = self.sandbox_stack.pop().unwrap();
                let used = sf.entry_remaining.saturating_sub(self.remaining_steps);
                self.policy = sf.prev_policy;
                self.max_alloc_bytes = sf.prev_max_alloc;
                self.remaining_steps = sf.prev_remaining_steps.saturating_sub(used);
            } else {
                break;
            }
        }
        while let Some(top) = self.dry_run_stack.last() {
            if top.frame_depth > depth {
                let df = self.dry_run_stack.pop().unwrap();
                self.virtual_env = df.prev_venv;
            } else {
                break;
            }
        }
    }

    pub fn run(&mut self, module: &CompiledModule) -> Result<Value, FlowError> {
        self.stack.clear();
        self.frames.clear();
        self.reentry_depth = 0;
        self.alloc_bytes = 0;
        self.steps_executed = 0;
        self.sandbox_stack.clear();
        self.dry_run_stack.clear();
        self.globals = vec![Value::Unit; module.global_names.len()];
        for (name, slot) in &module.builtin_slots {
            self.globals[*slot] = Value::Builtin(name.clone());
        }
        for (name, slot) in &module.extern_slots {
            if let Some(spec) = self.extern_specs.get(name) {
                self.globals[*slot] = Value::Extern(Box::new(spec.clone()));
            }
        }
        let main = Rc::new(Closure {
            code: module.main_code.clone(),
            upvalues: Vec::new(),
            memo: RefCell::new(None),
        });
        let local_count = main.code.local_count;
        self.stack.resize(local_count, Value::Unit);
        self.frames.push(CallFrame {
            closure: main,
            base: 0,
            ip: 0,
            call_span: None,
            has_callee_slot: false,
            entry_steps: self.steps_executed,
        });
        let res = self.dispatch(0);
        if res.is_err() {
            self.unwind_scopes_to(0);
        }
        res
    }

    #[inline(never)]
    fn invoke_extern(&mut self, spec: &ExternAdapterSpec, args: &[Value], span: &SourceSpan) -> Result<Value, FlowError> {
        if self.is_dry_run() && self.replayer.is_none() && !self.host_fns.contains_key(&spec.name) {
            if let Some(ref mut venv) = self.virtual_env {
                venv.record_journal(format!(
                    "{{\"kind\":\"extern.blocked\",\"target\":{}}}",
                    crate::error::json_escape(&spec.target_id())
                ));
            }
            return Err(FlowError::new(
                "RuntimeError",
                "R011",
                format!(
                    "Cannot execute extern subprocess '{}' inside dry_run (side effects cannot be rolled back)",
                    spec.name
                ),
                Some(span.clone()),
            )
            .with_hint("Mock the extern call via a replay trace or move it outside dry_run."));
        }
        let target = spec.target_id();
        let args_repr = if self.replayer.is_some() || self.recorder.is_some() {
            args.iter()
                .map(|a| value_to_json_strict(a).unwrap_or_else(|_| "null".to_string()))
                .collect::<Vec<_>>()
                .join(",")
                .into_bytes()
        } else {
            Vec::new()
        };
        if let Some(ref mut rep) = self.replayer {
            let ev = rep.next_event("extern", &target, &args_repr, span)?;
            return TraceReplayer::decode_value(&ev, &spec.ret_type, &self.record_fields, self.result_type_id, span);
        }

        let res = if spec.binding.is_none() {
            if let Some(cb) = self.host_fns.get(&spec.name).cloned() {
                if let Some(denied) = self.policy.check_ffi(&target) {
                    if spec.returns_result_str() {
                        Ok(self.make_err(denied))
                    } else {
                        Err(FlowError::new("RuntimeError", "R006", denied, Some(span.clone())))
                    }
                } else {
                    cb(spec, args, span)
                }
            } else {
                call_extern(
                    spec,
                    args,
                    &self.policy,
                    &self.record_fields,
                    &mut self.workers.borrow_mut(),
                    self.result_type_id,
                    span,
                )
            }
        } else {
            call_extern(
                spec,
                args,
                &self.policy,
                &self.record_fields,
                &mut self.workers.borrow_mut(),
                self.result_type_id,
                span,
            )
        };
        if let Ok(ref val) = res {
            if let Err(msg) = crate::interop::validate_record_invariants(val, &self.record_invariants) {
                return Err(FlowError::new(
                    "ContractViolation",
                    "C003",
                    msg,
                    Some(span.clone()),
                ));
            }
        }
        if let (Ok(ref val), Some(ref mut rec)) = (&res, &mut self.recorder) {
            let is_ok = !matches!(val, Value::Variant { tag: 1, .. });
            rec.record_value("extern", &target, &args_repr, is_ok, val);
        }
        res
    }

    #[inline]
    pub fn call_value_1(&mut self, callee: &Value, arg0: Value, span: &SourceSpan) -> Result<Value, FlowError> {
        match callee {
            Value::Closure(cl) => {
                if self.reentry_depth >= self.max_reentry_depth {
                    return Err(FlowError::new(
                        "RuntimeError",
                        "R005",
                        format!("Maximum callback re-entry depth ({}) exceeded", self.max_reentry_depth),
                        Some(span.clone()),
                    )
                    .with_hint("Avoid deeply recursive calls nested inside map/filter/reduce."));
                }
                if self.frames.len() >= self.max_call_depth {
                    return Err(FlowError::new(
                        "RuntimeError",
                        "R005",
                        format!("Maximum call stack depth ({}) exceeded", self.max_call_depth),
                        Some(span.clone()),
                    ));
                }
                self.reentry_depth += 1;
                let base_depth = self.frames.len();
                let base = self.stack.len();
                let local_count = cl.code.local_count;
                self.stack.push(arg0);
                if local_count > 1 {
                    self.stack.resize(base + local_count, Value::Unit);
                }
                let call_span = if cl.code.contracts.is_empty() { None } else { Some(span.clone()) };
                self.frames.push(CallFrame {
                    closure: cl.clone(),
                    base,
                    ip: 0,
                    call_span,
                    has_callee_slot: false,
                    entry_steps: self.steps_executed,
                });
                let res = self.dispatch(base_depth);
                self.reentry_depth -= 1;
                res
            }
            other => self.call_value(other.clone(), vec![arg0], span),
        }
    }

    #[inline]
    pub fn call_value_2(&mut self, callee: &Value, arg0: Value, arg1: Value, span: &SourceSpan) -> Result<Value, FlowError> {
        match callee {
            Value::Closure(cl) => {
                if self.reentry_depth >= self.max_reentry_depth {
                    return Err(FlowError::new(
                        "RuntimeError",
                        "R005",
                        format!("Maximum callback re-entry depth ({}) exceeded", self.max_reentry_depth),
                        Some(span.clone()),
                    )
                    .with_hint("Avoid deeply recursive calls nested inside map/filter/reduce."));
                }
                if self.frames.len() >= self.max_call_depth {
                    return Err(FlowError::new(
                        "RuntimeError",
                        "R005",
                        format!("Maximum call stack depth ({}) exceeded", self.max_call_depth),
                        Some(span.clone()),
                    ));
                }
                self.reentry_depth += 1;
                let base_depth = self.frames.len();
                let base = self.stack.len();
                let local_count = cl.code.local_count;
                self.stack.push(arg0);
                self.stack.push(arg1);
                if local_count > 2 {
                    self.stack.resize(base + local_count, Value::Unit);
                }
                let call_span = if cl.code.contracts.is_empty() { None } else { Some(span.clone()) };
                self.frames.push(CallFrame {
                    closure: cl.clone(),
                    base,
                    ip: 0,
                    call_span,
                    has_callee_slot: false,
                    entry_steps: self.steps_executed,
                });
                let res = self.dispatch(base_depth);
                self.reentry_depth -= 1;
                res
            }
            other => self.call_value(other.clone(), vec![arg0, arg1], span),
        }
    }

    pub fn call_value(&mut self, callee: Value, args: Vec<Value>, span: &SourceSpan) -> Result<Value, FlowError> {
        match callee {
            Value::Builtin(name) => call_builtin(self, &name, args, span),
            Value::Extern(spec) => self.invoke_extern(&spec, &args, span),
            Value::Closure(cl) => {
                if self.reentry_depth >= self.max_reentry_depth {
                    return Err(FlowError::new(
                        "RuntimeError",
                        "R005",
                        format!("Maximum callback re-entry depth ({}) exceeded", self.max_reentry_depth),
                        Some(span.clone()),
                    )
                    .with_hint("Avoid deeply recursive calls nested inside map/filter/reduce."));
                }
                if self.frames.len() >= self.max_call_depth {
                    return Err(FlowError::new(
                        "RuntimeError",
                        "R005",
                        format!("Maximum call stack depth ({}) exceeded", self.max_call_depth),
                        Some(span.clone()),
                    ));
                }
                self.reentry_depth += 1;
                let base_depth = self.frames.len();
                let base = self.stack.len();
                let local_count = cl.code.local_count;
                self.stack.extend(args);
                if self.stack.len() < base + local_count {
                    self.stack.resize(base + local_count, Value::Unit);
                }
                let call_span = if cl.code.contracts.is_empty() { None } else { Some(span.clone()) };
                self.frames.push(CallFrame {
                    closure: cl,
                    base,
                    ip: 0,
                    call_span,
                    has_callee_slot: false,
                    entry_steps: self.steps_executed,
                });
                let res = self.dispatch(base_depth);
                self.reentry_depth -= 1;
                res
            }
            _ => Err(FlowError::new("RuntimeError", "R999", "Attempted to call non-function value", Some(span.clone()))),
        }
    }

    #[inline(never)]
    fn op_memo_lookup(&mut self, frame_idx: usize, base: usize, arity: usize, span: &SourceSpan) -> Result<Option<Value>, FlowError> {
        let key_opt = encode_memo_key(&self.stack[base..base + arity]);
        if let Some(key) = key_opt {
            let cached = self.frames[frame_idx]
                .closure
                .memo
                .borrow()
                .as_ref()
                .and_then(|mc| mc.map.get(&key).cloned());
            if let Some(val) = cached {
                self.charge_fuel(1 + arity as u64, span)?;
                return Ok(Some(val));
            }
        }
        Ok(None)
    }

    #[inline(never)]
    fn op_memo_store(&mut self, frame_idx: usize, base: usize, arity: usize, span: &SourceSpan) -> Result<(), FlowError> {
        if let Some(key) = encode_memo_key(&self.stack[base..base + arity]) {
            let val = self.stack.last().unwrap().clone();
            let est_bytes = (key.len() as u64).saturating_add(64);
            self.charge_alloc(est_bytes, span)?;
            let mut slot = self.frames[frame_idx].closure.memo.borrow_mut();
            let mc = slot.get_or_insert_with(MemoCache::default);
            if !mc.map.contains_key(&key) {
                if mc.order.len() >= MAX_MEMO_ENTRIES {
                    if let Some(old_k) = mc.order.pop_front() {
                        mc.map.remove(&old_k);
                    }
                }
                mc.order.push_back(key.clone());
                mc.map.insert(key, val);
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn op_enter_sandbox(&mut self, spec_str: &str, sp: &SourceSpan) -> Result<(), FlowError> {
        let jv = crate::stdlib::parse_json(spec_str).map_err(|e| {
            FlowError::new("RuntimeError", "R006", format!("Invalid sandbox spec: {}", e), Some(sp.clone()))
        })?;
        let crate::stdlib::JsonVal::Obj(obj) = jv else {
            return Err(FlowError::new("RuntimeError", "R006", "Sandbox spec must be JSON object", Some(sp.clone())));
        };
        let get_list = |k: &str| -> Option<Vec<String>> {
            match obj.get(k)? {
                crate::stdlib::JsonVal::Arr(xs) => Some(
                    xs.iter()
                        .filter_map(|x| match x {
                            crate::stdlib::JsonVal::Str(s) => Some(s.clone()),
                            _ => None,
                        })
                        .collect(),
                ),
                _ => None,
            }
        };
        let has_max_mem = matches!(obj.get("has_max_mem_mb"), Some(crate::stdlib::JsonVal::Bool(true)));
        let has_max_steps = matches!(obj.get("has_max_steps"), Some(crate::stdlib::JsonVal::Bool(true)));
        let req_mem_mb = if has_max_mem {
            match self.stack.pop().unwrap() {
                Value::Int(n) if n > 0 => Some(n as u64),
                _ => return Err(FlowError::new("TypeError", "T026", "sandbox max_mem_mb must be > 0", Some(sp.clone()))),
            }
        } else {
            None
        };
        let req_steps = if has_max_steps {
            match self.stack.pop().unwrap() {
                Value::Int(n) if n >= 0 => Some(n as u64),
                _ => return Err(FlowError::new("TypeError", "T026", "sandbox max_steps must be >= 0", Some(sp.clone()))),
            }
        } else {
            None
        };
        let next_policy = self
            .policy
            .narrow(
                get_list("allow_read").as_deref(),
                get_list("allow_write").as_deref(),
                get_list("allow_net").as_deref(),
                get_list("allow_env").as_deref(),
                get_list("allow_ffi").as_deref(),
                get_list("allow_db").as_deref(),
                get_list("allow_wasm").as_deref(),
            )
            .map_err(|msg| FlowError::new("PolicyError", "R006", msg, Some(sp.clone())))?;
        let prev_policy = std::mem::replace(&mut self.policy, next_policy);
        let prev_max_alloc = self.max_alloc_bytes;
        if let Some(mb) = req_mem_mb {
            self.max_alloc_bytes = self.max_alloc_bytes.min(mb.saturating_mul(1024 * 1024));
        }
        let prev_remaining_steps = self.remaining_steps;
        if let Some(st) = req_steps {
            self.remaining_steps = self.remaining_steps.min(st);
        }
        let entry_remaining = self.remaining_steps;
        self.sandbox_stack.push(SandboxFrame {
            frame_depth: self.frames.len(),
            prev_policy,
            prev_max_alloc,
            prev_remaining_steps,
            entry_remaining,
        });
        Ok(())
    }

    #[inline(never)]
    fn op_enter_dry_run(&mut self) {
        let prev_venv = self.virtual_env.clone();
        let mut next = prev_venv.clone().unwrap_or_default();
        next.dry_run_mode = true;
        next.journal.clear();
        self.virtual_env = Some(next);
        self.dry_run_stack.push(DryRunFrame {
            frame_depth: self.frames.len(),
            prev_venv,
            entry_steps: self.steps_executed,
        });
    }

    #[inline(never)]
    fn op_exit_dry_run(&mut self, type_id: u32, type_name: &str, field_names: &[String]) {
        let val = self.stack.pop().unwrap();
        let df = self.dry_run_stack.pop().unwrap();
        let journal = self
            .virtual_env
            .take()
            .map(|v| v.journal)
            .unwrap_or_default();
        self.virtual_env = df.prev_venv;
        let fuel_used = self.steps_executed.saturating_sub(df.entry_steps) as i64;
        let fields = vec![
            Value::List(journal.into_iter().map(Value::Str).collect()),
            Value::Int(fuel_used),
            val,
        ];
        self.stack.push(Value::Record(Box::new(RecordData {
            type_id,
            type_name: Rc::from(type_name),
            field_names: Rc::from(field_names.to_vec()),
            fields,
        })));
    }

    fn dispatch(&mut self, target_depth: usize) -> Result<Value, FlowError> {
        if self.frames.len() <= target_depth {
            return Ok(Value::Unit);
        }
        let mut frame_idx = self.frames.len() - 1;
        let mut base = self.frames[frame_idx].base;
        let mut ip = self.frames[frame_idx].ip;
        let mut code = self.frames[frame_idx].closure.code.clone();

        loop {
            if self.remaining_steps == 0 {
                let span = code.spans[ip].clone();
                return Err(FlowError::new(
                    "RuntimeError",
                    "R007",
                    "Execution budget exceeded (--max-steps)",
                    Some(span),
                )
                .with_hint("Increase --max-steps or check for an infinite loop."));
            }
            self.remaining_steps -= 1;
            self.steps_executed = self.steps_executed.saturating_add(1);
            #[cfg(not(target_arch = "wasm32"))]
            if (self.remaining_steps & 0xff) == 0 && self.deadline.is_some() {
                self.check_deadline_cold(&code, ip)?;
            }

            let op = code.ops[ip]; // Copy — zero allocation!
            ip += 1;

            match op {
                OpCode::LoadLocal(s) => {
                    let v = self.stack[base + s as usize].clone();
                    self.stack.push(v);
                }
                OpCode::StoreLocal(s) => {
                    let v = self.stack.pop().unwrap();
                    self.stack[base + s as usize] = v;
                }
                OpCode::LoadConst(ci) => {
                    let v = match &code.constants[ci as usize] {
                        Constant::Int(i) => Value::Int(*i),
                        Constant::Float(f) => Value::Float(*f),
                        Constant::Str(s) => Value::Str(s.clone()),
                        Constant::Bool(b) => Value::Bool(*b),
                        Constant::Code(_) => unreachable!(),
                    };
                    self.stack.push(v);
                }
                OpCode::LoadGlobal(s) => {
                    self.stack.push(self.globals[s as usize].clone());
                }
                OpCode::StoreGlobal(s) => {
                    let v = self.stack.pop().unwrap();
                    self.globals[s as usize] = v;
                }
                OpCode::LoadUpvalue(i) => {
                    let v = self.frames[frame_idx].closure.upvalues[i as usize].clone();
                    self.stack.push(v);
                }
                OpCode::LoadUnit => self.stack.push(Value::Unit),
                OpCode::Pop => {
                    self.stack.pop();
                }
                OpCode::Add => {
                    let b = self.stack.pop().unwrap();
                    let a = self.stack.pop().unwrap();
                    let res = match (a, b) {
                        (Value::Int(x), Value::Int(y)) => match x.checked_add(y) {
                            Some(v) => Value::Int(v),
                            None => {
                                let sp = code.spans[ip - 1].clone();
                                return Err(FlowError::new("RuntimeError", "R001", "Integer overflow in addition", Some(sp)));
                            }
                        },
                        (Value::Float(x), Value::Float(y)) => Value::Float(x + y),
                        (Value::Str(x), Value::Str(y)) => {
                            let new_len = x.len().saturating_add(y.len()) as u64;
                            if self.max_alloc_bytes != u64::MAX {
                                let sp = code.spans[ip - 1].clone();
                                self.charge_alloc(new_len, &sp)?;
                            }
                            Value::Str(format!("{}{}", x, y))
                        }
                        _ => unreachable!(),
                    };
                    self.stack.push(res);
                }
                OpCode::Sub => {
                    let b = self.stack.pop().unwrap();
                    let a = self.stack.pop().unwrap();
                    let res = match (a, b) {
                        (Value::Int(x), Value::Int(y)) => match x.checked_sub(y) {
                            Some(v) => Value::Int(v),
                            None => {
                                let sp = code.spans[ip - 1].clone();
                                return Err(FlowError::new("RuntimeError", "R001", "Integer overflow in subtraction", Some(sp)));
                            }
                        },
                        (Value::Float(x), Value::Float(y)) => Value::Float(x - y),
                        _ => unreachable!(),
                    };
                    self.stack.push(res);
                }
                OpCode::Mul => {
                    let b = self.stack.pop().unwrap();
                    let a = self.stack.pop().unwrap();
                    let res = match (a, b) {
                        (Value::Int(x), Value::Int(y)) => match x.checked_mul(y) {
                            Some(v) => Value::Int(v),
                            None => {
                                let sp = code.spans[ip - 1].clone();
                                return Err(FlowError::new("RuntimeError", "R001", "Integer overflow in multiplication", Some(sp)));
                            }
                        },
                        (Value::Float(x), Value::Float(y)) => Value::Float(x * y),
                        _ => unreachable!(),
                    };
                    self.stack.push(res);
                }
                OpCode::Div => {
                    let b = self.stack.pop().unwrap();
                    let a = self.stack.pop().unwrap();
                    match (a, b) {
                        (Value::Int(_), Value::Int(0)) => {
                            let sp = code.spans[ip - 1].clone();
                            return Err(FlowError::new("RuntimeError", "R001", "Division by zero", Some(sp)));
                        }
                        (Value::Float(_), Value::Float(y)) if y == 0.0 => {
                            let sp = code.spans[ip - 1].clone();
                            return Err(FlowError::new("RuntimeError", "R001", "Division by zero", Some(sp)));
                        }
                        (Value::Int(x), Value::Int(y)) => match x.checked_div_euclid(y) {
                            Some(v) => self.stack.push(Value::Int(v)),
                            None => {
                                let sp = code.spans[ip - 1].clone();
                                return Err(FlowError::new("RuntimeError", "R001", "Integer overflow in division", Some(sp)));
                            }
                        },
                        (Value::Float(x), Value::Float(y)) => self.stack.push(Value::Float(x / y)),
                        _ => unreachable!(),
                    }
                }
                OpCode::Mod => {
                    let b = self.stack.pop().unwrap();
                    let a = self.stack.pop().unwrap();
                    match (a, b) {
                        (Value::Int(_), Value::Int(0)) => {
                            let sp = code.spans[ip - 1].clone();
                            return Err(FlowError::new("RuntimeError", "R001", "Modulo by zero", Some(sp)));
                        }
                        (Value::Int(x), Value::Int(y)) => match x.checked_rem_euclid(y) {
                            Some(v) => self.stack.push(Value::Int(v)),
                            None => {
                                let sp = code.spans[ip - 1].clone();
                                return Err(FlowError::new("RuntimeError", "R001", "Integer overflow in modulo", Some(sp)));
                            }
                        },
                        _ => unreachable!(),
                    }
                }
                OpCode::Neg => {
                    let v = match self.stack.pop().unwrap() {
                        Value::Int(i) => match i.checked_neg() {
                            Some(n) => Value::Int(n),
                            None => {
                                let sp = code.spans[ip - 1].clone();
                                return Err(FlowError::new("RuntimeError", "R001", "Integer overflow in negation", Some(sp)));
                            }
                        },
                        Value::Float(f) => Value::Float(-f),
                        _ => unreachable!(),
                    };
                    self.stack.push(v);
                }
                OpCode::Not => {
                    let Value::Bool(b) = self.stack.pop().unwrap() else { unreachable!() };
                    self.stack.push(Value::Bool(!b));
                }
                OpCode::Eq => {
                    let b = self.stack.pop().unwrap();
                    let a = self.stack.pop().unwrap();
                    self.stack.push(Value::Bool(a == b));
                }
                OpCode::Neq => {
                    let b = self.stack.pop().unwrap();
                    let a = self.stack.pop().unwrap();
                    self.stack.push(Value::Bool(a != b));
                }
                OpCode::Lt => {
                    let b = self.stack.pop().unwrap();
                    let a = self.stack.pop().unwrap();
                    let ok = match (a, b) {
                        (Value::Int(x), Value::Int(y)) => x < y,
                        (Value::Float(x), Value::Float(y)) => x < y,
                        _ => unreachable!(),
                    };
                    self.stack.push(Value::Bool(ok));
                }
                OpCode::Lte => {
                    let b = self.stack.pop().unwrap();
                    let a = self.stack.pop().unwrap();
                    let ok = match (a, b) {
                        (Value::Int(x), Value::Int(y)) => x <= y,
                        (Value::Float(x), Value::Float(y)) => x <= y,
                        _ => unreachable!(),
                    };
                    self.stack.push(Value::Bool(ok));
                }
                OpCode::Gt => {
                    let b = self.stack.pop().unwrap();
                    let a = self.stack.pop().unwrap();
                    let ok = match (a, b) {
                        (Value::Int(x), Value::Int(y)) => x > y,
                        (Value::Float(x), Value::Float(y)) => x > y,
                        _ => unreachable!(),
                    };
                    self.stack.push(Value::Bool(ok));
                }
                OpCode::Gte => {
                    let b = self.stack.pop().unwrap();
                    let a = self.stack.pop().unwrap();
                    let ok = match (a, b) {
                        (Value::Int(x), Value::Int(y)) => x >= y,
                        (Value::Float(x), Value::Float(y)) => x >= y,
                        _ => unreachable!(),
                    };
                    self.stack.push(Value::Bool(ok));
                }
                OpCode::Jump(t) => ip = t as usize,
                OpCode::JumpIfFalse(t) => {
                    if let Value::Bool(false) = self.stack.pop().unwrap() {
                        ip = t as usize;
                    }
                }
                OpCode::JumpIfTrue(t) => {
                    if let Value::Bool(true) = self.stack.pop().unwrap() {
                        ip = t as usize;
                    }
                }
                OpCode::Call(argc_u16) => {
                    let argc = argc_u16 as usize;
                    let arg_start = self.stack.len() - argc;
                    let callee_idx = arg_start - 1;
                    self.frames[frame_idx].ip = ip;
                    match &self.stack[callee_idx] {
                        Value::Closure(cl) => {
                            if self.frames.len() >= self.max_call_depth {
                                let sp = code.spans[ip - 1].clone();
                                return Err(FlowError::new(
                                    "RuntimeError",
                                    "R005",
                                    format!("Maximum call stack depth ({}) exceeded", self.max_call_depth),
                                    Some(sp),
                                )
                                .with_hint("Check for infinite recursion."));
                            }
                            let cl = cl.clone();
                            let local_count = cl.code.local_count;
                            if self.stack.len() < arg_start + local_count {
                                self.stack.resize(arg_start + local_count, Value::Unit);
                            }
                            let call_span = if cl.code.contracts.is_empty() {
                                None
                            } else {
                                Some(code.spans[ip - 1].clone())
                            };
                            code = cl.code.clone();
                            self.frames.push(CallFrame {
                                closure: cl,
                                base: arg_start,
                                ip: 0,
                                call_span,
                                has_callee_slot: true,
                                entry_steps: self.steps_executed,
                            });
                            frame_idx = self.frames.len() - 1;
                            base = arg_start;
                            ip = 0;
                        }
                        Value::Builtin(_) => {
                            let args = self.stack.split_off(arg_start);
                            let Value::Builtin(name) = self.stack.pop().unwrap() else { unreachable!() };
                            let sp = code.spans[ip - 1].clone();
                            let val = call_builtin(self, &name, args, &sp)?;
                            self.stack.push(val);
                        }
                        Value::Extern(_) => {
                            let args = self.stack.split_off(arg_start);
                            let Value::Extern(spec) = self.stack.pop().unwrap() else { unreachable!() };
                            let sp = code.spans[ip - 1].clone();
                            let val = self.invoke_extern(&spec, &args, &sp)?;
                            self.stack.push(val);
                        }
                        _ => {
                            let sp = code.spans[ip - 1].clone();
                            return Err(FlowError::new("RuntimeError", "R999", "Attempted to call non-function value", Some(sp)));
                        }
                    }
                }
                OpCode::TailCall(argc_u16) => {
                    let argc = argc_u16 as usize;
                    let arg_start = self.stack.len() - argc;
                    for i in 0..argc {
                        self.stack.swap(base + i, arg_start + i);
                    }
                    let local_count = code.local_count;
                    self.stack.truncate(base + argc);
                    if local_count > argc {
                        self.stack.resize(base + local_count, Value::Unit);
                    }
                    ip = 0;
                }
                OpCode::Return => {
                    let res = self.stack.pop().unwrap();
                    let popped = self.frames.pop().unwrap();
                    self.unwind_scopes_to(self.frames.len());
                    let cut = if popped.has_callee_slot { popped.base - 1 } else { popped.base };
                    self.stack.truncate(cut);
                    if self.frames.len() == target_depth {
                        return Ok(res);
                    }
                    self.stack.push(res);
                    frame_idx = self.frames.len() - 1;
                    let fr = &self.frames[frame_idx];
                    base = fr.base;
                    ip = fr.ip;
                    code = fr.closure.code.clone();
                }
                OpCode::MakeClosure(ci) => {
                    let sub_code = match &code.constants[ci as usize] {
                        Constant::Code(c) => c.clone(),
                        _ => unreachable!(),
                    };
                    let uvs = sub_code
                        .upvalues
                        .iter()
                        .map(|u| {
                            if u.is_local {
                                self.stack[base + u.index].clone()
                            } else {
                                self.frames[frame_idx].closure.upvalues[u.index].clone()
                            }
                        })
                        .collect();
                    self.stack.push(Value::Closure(Rc::new(Closure {
                        code: sub_code,
                        upvalues: uvs,
                        memo: RefCell::new(None),
                    })));
                }
                OpCode::BuildList(n) => {
                    let start = self.stack.len() - n as usize;
                    let elems = self.stack.split_off(start);
                    if self.max_alloc_bytes != u64::MAX {
                        let sp = code.spans[ip - 1].clone();
                        self.charge_alloc((elems.len() as u64).saturating_mul(48), &sp)?;
                    }
                    self.stack.push(Value::List(elems));
                }
                OpCode::IndexList => {
                    let Value::Int(idx) = self.stack.pop().unwrap() else { unreachable!() };
                    let Value::List(xs) = self.stack.pop().unwrap() else { unreachable!() };
                    if idx < 0 || (idx as usize) >= xs.len() {
                        let sp = code.spans[ip - 1].clone();
                        return Err(FlowError::new(
                            "RuntimeError",
                            "R002",
                            format!("List index {} out of bounds for length {}", idx, xs.len()),
                            Some(sp),
                        ));
                    }
                    self.stack.push(xs[idx as usize].clone());
                }
                OpCode::BuildRecord(rm_idx) => {
                    let meta = &code.records[rm_idx as usize];
                    let type_id = meta.type_id;
                    let type_name: Rc<str> = Rc::from(meta.type_name.as_str());
                    let field_names: Rc<[String]> = Rc::from(meta.field_names.as_slice());
                    let n = meta.field_order.len();
                    let mut fields = vec![Value::Unit; n];
                    for pos in (0..n).rev() {
                        let val = self.stack.pop().unwrap();
                        let target_idx = meta.field_order[pos] as usize;
                        fields[target_idx] = val;
                    }
                    self.stack.push(Value::Record(Box::new(RecordData {
                        type_id,
                        type_name,
                        field_names,
                        fields,
                    })));
                }
                OpCode::GetField(fidx) => {
                    let Value::Record(r) = self.stack.pop().unwrap() else { unreachable!() };
                    self.stack.push(r.fields[fidx as usize].clone());
                }
                OpCode::MakeVariant(vm_idx) => {
                    let meta = &code.variants[vm_idx as usize];
                    let (type_id, tag, has_payload) = (meta.type_id, meta.tag, meta.has_payload);
                    let tag_name: Rc<str> = Rc::from(meta.tag_name.as_str());
                    let payload = if has_payload { self.stack.pop().unwrap() } else { Value::Unit };
                    self.stack.push(Value::Variant { type_id, tag, tag_name, payload: Box::new(payload) });
                }
                OpCode::CheckTag(type_id, tag) => {
                    let v = self.stack.pop().unwrap();
                    let matched = matches!(v, Value::Variant { type_id: tid, tag: t, .. } if tid == type_id && t == tag);
                    self.stack.push(Value::Bool(matched));
                }
                OpCode::UnwrapPayload => {
                    let Value::Variant { payload, .. } = self.stack.pop().unwrap() else { unreachable!() };
                    self.stack.push(*payload);
                }
                OpCode::TryUnwrap => {
                    let res = self.stack.pop().unwrap();
                    let is_ok = matches!(&res, Value::Variant { tag: 0, .. });
                    if is_ok {
                        let Value::Variant { payload, .. } = res else { unreachable!() };
                        self.stack.push(*payload);
                    } else {
                        let local_end = base + code.local_count;
                        self.stack.truncate(local_end);
                        let eip = code.ensure_ip;
                        let rslot = code.result_slot;
                        if let (Some(e), Some(rs)) = (eip, rslot) {
                            self.stack[base + rs] = res;
                            ip = e;
                        } else {
                            let popped = self.frames.pop().unwrap();
                            self.unwind_scopes_to(self.frames.len());
                            let cut = if popped.has_callee_slot { popped.base - 1 } else { popped.base };
                            self.stack.truncate(cut);
                            if self.frames.len() == target_depth {
                                return Ok(res);
                            }
                            self.stack.push(res);
                            frame_idx = self.frames.len() - 1;
                            let fr = &self.frames[frame_idx];
                            base = fr.base;
                            ip = fr.ip;
                            code = fr.closure.code.clone();
                        }
                    }
                }
                OpCode::CheckRequire(cm_idx) => {
                    let Value::Bool(ok) = self.stack.pop().unwrap() else { unreachable!() };
                    if !ok {
                        let cm = &code.contracts[cm_idx as usize];
                        if cm.fn_name.starts_with("type ") {
                            return Err(FlowError::new(
                                "ContractViolation",
                                "C003",
                                format!("Record invariant failed in '{}'", cm.fn_name),
                                Some(cm.span.clone()),
                            ));
                        }
                        let loc = self.frames[frame_idx]
                            .call_span
                            .as_ref()
                            .map(|s| format!("{}:{}:{}", s.file, s.line, s.col))
                            .unwrap_or_else(|| "unknown".to_string());
                        return Err(FlowError::new(
                            "ContractViolation",
                            "C001",
                            format!("Precondition failed in '{}' (called at {})", cm.fn_name, loc),
                            Some(cm.span.clone()),
                        )
                        .with_hint("Caller violated a 'require' contract."));
                    }
                }
                OpCode::CheckEnsure(cm_idx) => {
                    let Value::Bool(ok) = self.stack.pop().unwrap() else { unreachable!() };
                    if !ok {
                        let cm = &code.contracts[cm_idx as usize];
                        if cm.fn_name.starts_with("fuel ") {
                            let used = self.steps_executed.saturating_sub(self.frames[frame_idx].entry_steps);
                            return Err(FlowError::new(
                                "ContractViolation",
                                "C004",
                                format!("Fuel contract failed in '{}' (used {} instructions)", cm.fn_name, used),
                                Some(cm.span.clone()),
                            )
                            .with_hint("Optimize the algorithm or raise the 'ensure fuel <= N' budget."));
                        }
                        let res_val = code
                            .result_slot
                            .map(|rs| self.stack[base + rs].format_flow())
                            .unwrap_or_else(|| "()".to_string());
                        return Err(FlowError::new(
                            "ContractViolation",
                            "C002",
                            format!("Postcondition failed in '{}' (result = {})", cm.fn_name, res_val),
                            Some(cm.span.clone()),
                        )
                        .with_hint("Function return value violated an 'ensure' contract."));
                    }
                }
                OpCode::LoadFuelUsed => {
                    let used = self.steps_executed.saturating_sub(self.frames[frame_idx].entry_steps);
                    self.stack.push(Value::Int(used as i64));
                }
                OpCode::MemoLookup => {
                    let sp = code.spans[ip - 1].clone();
                    if let Some(val) = self.op_memo_lookup(frame_idx, base, code.arity, &sp)? {
                        let popped = self.frames.pop().unwrap();
                        self.unwind_scopes_to(self.frames.len());
                        let cut = if popped.has_callee_slot { popped.base - 1 } else { popped.base };
                        self.stack.truncate(cut);
                        if self.frames.len() == target_depth {
                            return Ok(val);
                        }
                        self.stack.push(val);
                        frame_idx = self.frames.len() - 1;
                        let fr = &self.frames[frame_idx];
                        base = fr.base;
                        ip = fr.ip;
                        code = fr.closure.code.clone();
                    }
                }
                OpCode::MemoStore => {
                    let sp = code.spans[ip - 1].clone();
                    self.op_memo_store(frame_idx, base, code.arity, &sp)?;
                }
                OpCode::EnterSandbox(ci) => {
                    let sp = code.spans[ip - 1].clone();
                    let spec_str = match &code.constants[ci as usize] {
                        Constant::Str(s) => s.clone(),
                        _ => unreachable!(),
                    };
                    self.op_enter_sandbox(&spec_str, &sp)?;
                }
                OpCode::ExitSandbox => {
                    if let Some(sf) = self.sandbox_stack.pop() {
                        let used = sf.entry_remaining.saturating_sub(self.remaining_steps);
                        self.policy = sf.prev_policy;
                        self.max_alloc_bytes = sf.prev_max_alloc;
                        self.remaining_steps = sf.prev_remaining_steps.saturating_sub(used);
                    }
                }
                OpCode::EnterDryRun => self.op_enter_dry_run(),
                OpCode::ExitDryRun(rm_idx) => {
                    let rm = &code.records[rm_idx as usize];
                    self.op_exit_dry_run(rm.type_id, &rm.type_name, &rm.field_names);
                }
            }
        }
    }
}
