//! Zero-dependency deterministic execution trace recorder & replayer (`--record` / `--replay`).
//!
//! Captures every non-deterministic effect crossing the Flow VM boundary (`clock`, `uuid`, `fs.read`,
//! `env.read`, `extern`) with sequence number, target, `args_sha256` (avoiding plaintext request
//! secrets on disk), and result payload so failing or audited runs replay bit-for-bit offline.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::error::{json_escape, FlowError, SourceSpan};
use crate::interop::{json_to_value, value_to_json_strict};
use crate::stdlib::{parse_json, sha256_hex, JsonVal};
use crate::types::FlowType;
use crate::vm::Value;

pub const MAX_TRACE_EVENTS: usize = 100_000;
pub const MAX_TRACE_ENTRY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct TraceEvent {
    pub seq: u64,
    pub kind: String,
    pub target: String,
    pub args_sha256: String,
    pub ok: bool,
    pub value_json: String,
}

#[derive(Debug, Default)]
pub struct TraceRecorder {
    events: Vec<TraceEvent>,
    next_seq: u64,
    overflowed: bool,
}

impl TraceRecorder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_raw_json(
        &mut self,
        kind: &str,
        target: &str,
        args_repr: &[u8],
        ok: bool,
        value_json: String,
    ) {
        if self.overflowed || self.events.len() >= MAX_TRACE_EVENTS || value_json.len() > MAX_TRACE_ENTRY_BYTES {
            self.overflowed = true;
            return;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.events.push(TraceEvent {
            seq,
            kind: kind.to_string(),
            target: target.to_string(),
            args_sha256: sha256_hex(args_repr),
            ok,
            value_json,
        });
    }

    pub fn record_value(
        &mut self,
        kind: &str,
        target: &str,
        args_repr: &[u8],
        ok: bool,
        val: &Value,
    ) {
        if let Ok(vj) = value_to_json_strict(val) {
            self.record_raw_json(kind, target, args_repr, ok, vj);
        }
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn to_json(&self) -> Result<String, String> {
        if self.overflowed {
            return Err(format!(
                "Trace exceeded safety cap ({} events / {} bytes per entry)",
                MAX_TRACE_EVENTS, MAX_TRACE_ENTRY_BYTES
            ));
        }
        let mut lines = Vec::with_capacity(self.events.len());
        for ev in &self.events {
            lines.push(format!(
                "    {{\"seq\":{},\"kind\":{},\"target\":{},\"args_sha256\":{},\"ok\":{},\"value\":{}}}",
                ev.seq,
                json_escape(&ev.kind),
                json_escape(&ev.target),
                json_escape(&ev.args_sha256),
                if ev.ok { "true" } else { "false" },
                ev.value_json
            ));
        }
        Ok(format!(
            "{{\n  \"schema_version\": 1,\n  \"events\": [\n{}\n  ]\n}}\n",
            lines.join(",\n")
        ))
    }

    pub fn write_to_file(&self, path: impl AsRef<Path>) -> Result<(), String> {
        let json = self.to_json()?;
        fs::write(path.as_ref(), json.as_bytes())
            .map_err(|e| format!("Failed writing trace file {}: {}", path.as_ref().display(), e))
    }
}

#[derive(Debug, Clone)]
pub struct ReplayEvent {
    pub seq: u64,
    pub kind: String,
    pub target: String,
    pub args_sha256: String,
    pub ok: bool,
    pub value: JsonVal,
}

#[derive(Debug)]
pub struct TraceReplayer {
    events: Vec<ReplayEvent>,
    cursor: usize,
}

impl TraceReplayer {
    pub fn from_json(text: &str) -> Result<Self, String> {
        let JsonVal::Obj(mut root) = parse_json(text)? else {
            return Err("Trace file root must be a JSON object".to_string());
        };
        match root.get("schema_version") {
            Some(JsonVal::Int(1)) => {}
            _ => return Err("Unsupported trace schema_version (expected 1)".to_string()),
        }
        let Some(JsonVal::Arr(raw_events)) = root.remove("events") else {
            return Err("Trace file missing 'events' array".to_string());
        };
        if raw_events.len() > MAX_TRACE_EVENTS {
            return Err(format!("Trace file exceeds {} event limit", MAX_TRACE_EVENTS));
        }
        let mut events = Vec::with_capacity(raw_events.len());
        for raw in raw_events {
            let JsonVal::Obj(mut obj) = raw else {
                return Err("Trace event must be a JSON object".to_string());
            };
            let Some(JsonVal::Int(seq)) = obj.get("seq").cloned() else {
                return Err("Trace event missing integer 'seq'".to_string());
            };
            let Some(JsonVal::Str(kind)) = obj.remove("kind") else {
                return Err("Trace event missing string 'kind'".to_string());
            };
            let Some(JsonVal::Str(target)) = obj.remove("target") else {
                return Err("Trace event missing string 'target'".to_string());
            };
            let Some(JsonVal::Str(args_sha256)) = obj.remove("args_sha256") else {
                return Err("Trace event missing string 'args_sha256'".to_string());
            };
            let Some(JsonVal::Bool(ok)) = obj.get("ok").cloned() else {
                return Err("Trace event missing boolean 'ok'".to_string());
            };
            let value = obj.remove("value").unwrap_or(JsonVal::Null);
            events.push(ReplayEvent {
                seq: seq as u64,
                kind,
                target,
                args_sha256,
                ok,
                value,
            });
        }
        Ok(Self { events, cursor: 0 })
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, String> {
        let text = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("Failed reading trace file {}: {}", path.as_ref().display(), e))?;
        Self::from_json(&text)
    }

    pub fn next_event(
        &mut self,
        expected_kind: &str,
        expected_target: &str,
        args_repr: &[u8],
        span: &SourceSpan,
    ) -> Result<ReplayEvent, FlowError> {
        let Some(ev) = self.events.get(self.cursor).cloned() else {
            return Err(FlowError::new(
                "ReplayError",
                "R010",
                format!(
                    "Replay trace exhausted at seq {}: unexpected {} ({:?})",
                    self.cursor, expected_kind, expected_target
                ),
                Some(span.clone()),
            ));
        };
        let actual_hash = sha256_hex(args_repr);
        if ev.kind != expected_kind || ev.target != expected_target || ev.args_sha256 != actual_hash {
            return Err(FlowError::new(
                "ReplayError",
                "R010",
                format!(
                    "Replay mismatch at seq {}: trace has ({}, {:?}) but execution requested ({}, {:?})",
                    ev.seq, ev.kind, ev.target, expected_kind, expected_target
                ),
                Some(span.clone()),
            ));
        }
        self.cursor += 1;
        Ok(ev)
    }

    pub fn decode_value(
        ev: &ReplayEvent,
        expected: &FlowType,
        record_fields: &HashMap<String, HashMap<String, FlowType>>,
        result_type_id: u16,
        span: &SourceSpan,
    ) -> Result<Value, FlowError> {
        json_to_value(&ev.value, expected, record_fields, result_type_id).map_err(|e| {
            FlowError::new(
                "ReplayError",
                "R010",
                format!("Replay value failed type validation at seq {}: {}", ev.seq, e),
                Some(span.clone()),
            )
        })
    }

    pub fn remaining(&self) -> usize {
        self.events.len().saturating_sub(self.cursor)
    }
}
