//! Proof-Carrying Bytecode (`.flb`) binary format with SHA-256 integrity & strict bytecode verification.
//!
//! Layout (`FLB1`):
//!   - 4 bytes:  magic `b"FLB1"`
//!   - 2 bytes:  format version (little-endian `u16`, currently `1`)
//!   - string:   compiler version (`env!("CARGO_PKG_VERSION")`)
//!   - string:   embedded Trust Receipt JSON
//!   - u16:      `result_type_id`
//!   - 32 bytes: SHA-256 digest of `payload`
//!   - u32:      `payload.len()`
//!   - payload:  compact binary encoding of `CompiledModule` (zero external dependencies)

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::rc::Rc;

use crate::bytecode::{CodeObject, Constant, ContractMeta, OpCode, RecordMeta, UpvalueSpec, VariantMeta};
use crate::compiler::CompiledModule;
use crate::error::SourceSpan;
use crate::stdlib::sha256_bytes;

pub const FLB_MAGIC: &[u8; 4] = b"FLB2";
pub const FLB_FORMAT_VERSION: u16 = 2;
const MAX_FLB_COLLECTION: usize = 1_000_000;
const MAX_FLB_DEPTH: usize = 32;

#[derive(Debug, Clone)]
pub struct FlbBundle {
    pub compiler_version: String,
    pub receipt_json: String,
    pub result_type_id: u16,
    pub module: CompiledModule,
}

// ==================== Binary Writer ====================

struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn new() -> Self {
        Self { buf: Vec::with_capacity(1024) }
    }
    fn u8(&mut self, v: u8) { self.buf.push(v); }
    fn u16(&mut self, v: u16) { self.buf.extend_from_slice(&v.to_le_bytes()); }
    fn u32(&mut self, v: u32) { self.buf.extend_from_slice(&v.to_le_bytes()); }
    fn i64(&mut self, v: i64) { self.buf.extend_from_slice(&v.to_le_bytes()); }
    fn f64(&mut self, v: f64) { self.buf.extend_from_slice(&v.to_le_bytes()); }
    fn bool(&mut self, v: bool) { self.u8(if v { 1 } else { 0 }); }
    fn str(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.buf.extend_from_slice(s.as_bytes());
    }
    fn span(&mut self, sp: &SourceSpan) {
        self.str(&sp.file);
        self.u32(sp.line as u32);
        self.u32(sp.col as u32);
        self.u32(sp.end_line as u32);
        self.u32(sp.end_col as u32);
    }
    fn opcode(&mut self, op: OpCode) {
        match op {
            OpCode::LoadConst(i) => { self.u8(0); self.u32(i); }
            OpCode::LoadUnit => self.u8(1),
            OpCode::Pop => self.u8(2),
            OpCode::LoadLocal(i) => { self.u8(3); self.u16(i); }
            OpCode::StoreLocal(i) => { self.u8(4); self.u16(i); }
            OpCode::LoadUpvalue(i) => { self.u8(5); self.u16(i); }
            OpCode::LoadGlobal(i) => { self.u8(6); self.u32(i); }
            OpCode::StoreGlobal(i) => { self.u8(7); self.u32(i); }
            OpCode::MakeClosure(i) => { self.u8(8); self.u32(i); }
            OpCode::Neg => self.u8(9),
            OpCode::Not => self.u8(10),
            OpCode::Add => self.u8(11),
            OpCode::Sub => self.u8(12),
            OpCode::Mul => self.u8(13),
            OpCode::Div => self.u8(14),
            OpCode::Mod => self.u8(15),
            OpCode::Eq => self.u8(16),
            OpCode::Neq => self.u8(17),
            OpCode::Lt => self.u8(18),
            OpCode::Lte => self.u8(19),
            OpCode::Gt => self.u8(20),
            OpCode::Gte => self.u8(21),
            OpCode::Jump(t) => { self.u8(22); self.u32(t); }
            OpCode::JumpIfFalse(t) => { self.u8(23); self.u32(t); }
            OpCode::JumpIfTrue(t) => { self.u8(24); self.u32(t); }
            OpCode::BuildList(n) => { self.u8(25); self.u32(n); }
            OpCode::IndexList => self.u8(26),
            OpCode::BuildRecord(i) => { self.u8(27); self.u32(i); }
            OpCode::GetField(i) => { self.u8(28); self.u16(i); }
            OpCode::MakeVariant(i) => { self.u8(29); self.u32(i); }
            OpCode::CheckTag(tid, tag) => { self.u8(30); self.u16(tid); self.u16(tag); }
            OpCode::UnwrapPayload => self.u8(31),
            OpCode::TryUnwrap => self.u8(32),
            OpCode::Call(argc) => { self.u8(33); self.u16(argc); }
            OpCode::TailCall(argc) => { self.u8(34); self.u16(argc); }
            OpCode::Return => self.u8(35),
            OpCode::CheckRequire(i) => { self.u8(36); self.u32(i); }
            OpCode::CheckEnsure(i) => { self.u8(37); self.u32(i); }
            OpCode::LoadFuelUsed => self.u8(38),
            OpCode::MemoLookup => self.u8(39),
            OpCode::MemoStore => self.u8(40),
            OpCode::EnterSandbox(i) => { self.u8(41); self.u32(i); }
            OpCode::ExitSandbox => self.u8(42),
            OpCode::EnterDryRun => self.u8(43),
            OpCode::ExitDryRun(i) => { self.u8(44); self.u32(i); }
        }
    }
    fn code_object(&mut self, c: &CodeObject) {
        self.str(&c.name);
        self.u32(c.arity as u32);
        self.u32(c.local_count as u32);
        self.u32(c.ops.len() as u32);
        for &op in &c.ops { self.opcode(op); }
        self.u32(c.spans.len() as u32);
        for sp in &c.spans { self.span(sp); }
        self.u32(c.constants.len() as u32);
        for k in &c.constants {
            match k {
                Constant::Int(v) => { self.u8(0); self.i64(*v); }
                Constant::Float(v) => { self.u8(1); self.f64(*v); }
                Constant::Str(s) => { self.u8(2); self.str(s); }
                Constant::Bool(b) => { self.u8(3); self.bool(*b); }
                Constant::Code(sub) => { self.u8(4); self.code_object(sub); }
            }
        }
        self.u32(c.records.len() as u32);
        for r in &c.records {
            self.u32(r.type_id);
            self.str(&r.type_name);
            self.u32(r.field_order.len() as u32);
            for &fo in &r.field_order { self.u16(fo); }
            self.u32(r.field_names.len() as u32);
            for fnm in &r.field_names { self.str(fnm); }
        }
        self.u32(c.variants.len() as u32);
        for v in &c.variants {
            self.u16(v.type_id);
            self.u16(v.tag);
            self.str(&v.type_name);
            self.str(&v.tag_name);
            self.bool(v.has_payload);
        }
        self.u32(c.contracts.len() as u32);
        for cm in &c.contracts {
            self.str(&cm.fn_name);
            self.span(&cm.span);
        }
        self.u32(c.upvalues.len() as u32);
        for uv in &c.upvalues {
            self.bool(uv.is_local);
            self.u32(uv.index as u32);
            self.str(&uv.name);
        }
        match c.ensure_ip {
            Some(ip) => { self.bool(true); self.u32(ip as u32); }
            None => self.bool(false),
        }
        match c.result_slot {
            Some(slot) => { self.bool(true); self.u32(slot as u32); }
            None => self.bool(false),
        }
    }
}

// ==================== Binary Reader ====================

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or_else(|| "FLB length overflow".to_string())?;
        if end > self.data.len() {
            return Err("Unexpected end of FLB file".to_string());
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, String> { Ok(self.take(1)?[0]) }
    fn u16(&mut self) -> Result<u16, String> {
        let b: [u8; 2] = self.take(2)?.try_into().unwrap();
        Ok(u16::from_le_bytes(b))
    }
    fn u32(&mut self) -> Result<u32, String> {
        let b: [u8; 4] = self.take(4)?.try_into().unwrap();
        Ok(u32::from_le_bytes(b))
    }
    fn count(&mut self, label: &str) -> Result<usize, String> {
        let n = self.u32()? as usize;
        if n > MAX_FLB_COLLECTION {
            return Err(format!("FLB {} count {} exceeds safety cap", label, n));
        }
        Ok(n)
    }
    fn i64(&mut self) -> Result<i64, String> {
        let b: [u8; 8] = self.take(8)?.try_into().unwrap();
        Ok(i64::from_le_bytes(b))
    }
    fn f64(&mut self) -> Result<f64, String> {
        let b: [u8; 8] = self.take(8)?.try_into().unwrap();
        Ok(f64::from_le_bytes(b))
    }
    fn bool(&mut self) -> Result<bool, String> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!("Invalid boolean byte {} in FLB", other)),
        }
    }
    fn str(&mut self) -> Result<String, String> {
        let len = self.u32()? as usize;
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| "Invalid UTF-8 string in FLB".to_string())
    }
    fn span(&mut self) -> Result<SourceSpan, String> {
        Ok(SourceSpan {
            file: self.str()?,
            line: self.u32()? as usize,
            col: self.u32()? as usize,
            end_line: self.u32()? as usize,
            end_col: self.u32()? as usize,
        })
    }
    fn opcode(&mut self) -> Result<OpCode, String> {
        Ok(match self.u8()? {
            0 => OpCode::LoadConst(self.u32()?),
            1 => OpCode::LoadUnit,
            2 => OpCode::Pop,
            3 => OpCode::LoadLocal(self.u16()?),
            4 => OpCode::StoreLocal(self.u16()?),
            5 => OpCode::LoadUpvalue(self.u16()?),
            6 => OpCode::LoadGlobal(self.u32()?),
            7 => OpCode::StoreGlobal(self.u32()?),
            8 => OpCode::MakeClosure(self.u32()?),
            9 => OpCode::Neg,
            10 => OpCode::Not,
            11 => OpCode::Add,
            12 => OpCode::Sub,
            13 => OpCode::Mul,
            14 => OpCode::Div,
            15 => OpCode::Mod,
            16 => OpCode::Eq,
            17 => OpCode::Neq,
            18 => OpCode::Lt,
            19 => OpCode::Lte,
            20 => OpCode::Gt,
            21 => OpCode::Gte,
            22 => OpCode::Jump(self.u32()?),
            23 => OpCode::JumpIfFalse(self.u32()?),
            24 => OpCode::JumpIfTrue(self.u32()?),
            25 => OpCode::BuildList(self.u32()?),
            26 => OpCode::IndexList,
            27 => OpCode::BuildRecord(self.u32()?),
            28 => OpCode::GetField(self.u16()?),
            29 => OpCode::MakeVariant(self.u32()?),
            30 => OpCode::CheckTag(self.u16()?, self.u16()?),
            31 => OpCode::UnwrapPayload,
            32 => OpCode::TryUnwrap,
            33 => OpCode::Call(self.u16()?),
            34 => OpCode::TailCall(self.u16()?),
            35 => OpCode::Return,
            36 => OpCode::CheckRequire(self.u32()?),
            37 => OpCode::CheckEnsure(self.u32()?),
            38 => OpCode::LoadFuelUsed,
            39 => OpCode::MemoLookup,
            40 => OpCode::MemoStore,
            41 => OpCode::EnterSandbox(self.u32()?),
            42 => OpCode::ExitSandbox,
            43 => OpCode::EnterDryRun,
            44 => OpCode::ExitDryRun(self.u32()?),
            other => return Err(format!("Unknown FLB opcode tag {}", other)),
        })
    }
    fn code_object(&mut self, depth: usize) -> Result<CodeObject, String> {
        if depth > MAX_FLB_DEPTH {
            return Err(format!("FLB code nesting depth exceeded ({})", MAX_FLB_DEPTH));
        }
        let name = self.str()?;
        let arity = self.u32()? as usize;
        let local_count = self.u32()? as usize;
        let op_n = self.count("ops")?;
        let mut ops = Vec::with_capacity(op_n);
        for _ in 0..op_n { ops.push(self.opcode()?); }
        let sp_n = self.count("spans")?;
        let mut spans = Vec::with_capacity(sp_n);
        for _ in 0..sp_n { spans.push(self.span()?); }
        let c_n = self.count("constants")?;
        let mut constants = Vec::with_capacity(c_n);
        for _ in 0..c_n {
            let k = match self.u8()? {
                0 => Constant::Int(self.i64()?),
                1 => Constant::Float(self.f64()?),
                2 => Constant::Str(self.str()?),
                3 => Constant::Bool(self.bool()?),
                4 => Constant::Code(Rc::new(self.code_object(depth + 1)?)),
                other => return Err(format!("Unknown FLB constant tag {}", other)),
            };
            constants.push(k);
        }
        let r_n = self.count("records")?;
        let mut records = Vec::with_capacity(r_n);
        for _ in 0..r_n {
            let type_id = self.u32()?;
            let type_name = self.str()?;
            let fo_n = self.count("field_order")?;
            let mut field_order = Vec::with_capacity(fo_n);
            for _ in 0..fo_n { field_order.push(self.u16()?); }
            let fn_n = self.count("field_names")?;
            let mut field_names = Vec::with_capacity(fn_n);
            for _ in 0..fn_n { field_names.push(self.str()?); }
            records.push(RecordMeta { type_id, type_name, field_order, field_names });
        }
        let v_n = self.count("variants")?;
        let mut variants = Vec::with_capacity(v_n);
        for _ in 0..v_n {
            variants.push(VariantMeta {
                type_id: self.u16()?,
                tag: self.u16()?,
                type_name: self.str()?,
                tag_name: self.str()?,
                has_payload: self.bool()?,
            });
        }
        let ct_n = self.count("contracts")?;
        let mut contracts = Vec::with_capacity(ct_n);
        for _ in 0..ct_n {
            contracts.push(ContractMeta { fn_name: self.str()?, span: self.span()? });
        }
        let uv_n = self.count("upvalues")?;
        let mut upvalues = Vec::with_capacity(uv_n);
        for _ in 0..uv_n {
            upvalues.push(UpvalueSpec {
                is_local: self.bool()?,
                index: self.u32()? as usize,
                name: self.str()?,
            });
        }
        let ensure_ip = if self.bool()? { Some(self.u32()? as usize) } else { None };
        let result_slot = if self.bool()? { Some(self.u32()? as usize) } else { None };
        Ok(CodeObject {
            name,
            arity,
            local_count,
            ops,
            spans,
            constants,
            records,
            variants,
            contracts,
            upvalues,
            ensure_ip,
            result_slot,
        })
    }
}

// ==================== Strict Bytecode Verifier ====================

/// Verifies every jump target, slot index, constant/metadata index, and invariant on a `CompiledModule`.
pub fn verify_bytecode(module: &CompiledModule) -> Result<(), String> {
    let ng = module.global_names.len();
    for (name, slot) in &module.builtin_slots {
        if *slot >= ng {
            return Err(format!("FLB verifier: builtin '{}' slot {} out of bounds ({})", name, slot, ng));
        }
    }
    for (name, slot) in &module.extern_slots {
        if *slot >= ng {
            return Err(format!("FLB verifier: extern '{}' slot {} out of bounds ({})", name, slot, ng));
        }
    }
    verify_code(&module.main_code, ng, 0)
}

fn verify_code(code: &CodeObject, num_globals: usize, depth: usize) -> Result<(), String> {
    if depth > MAX_FLB_DEPTH {
        return Err(format!("FLB verifier: nesting depth {} exceeded", MAX_FLB_DEPTH));
    }
    if code.ops.len() != code.spans.len() {
        return Err(format!("FLB verifier: '{}' ops/spans length mismatch", code.name));
    }
    if code.arity > code.local_count {
        return Err(format!(
            "FLB verifier: '{}' arity {} exceeds local_count {}",
            code.name, code.arity, code.local_count
        ));
    }
    if let Some(eip) = code.ensure_ip {
        if eip >= code.ops.len() {
            return Err(format!("FLB verifier: '{}' ensure_ip {} out of bounds", code.name, eip));
        }
    }
    if let Some(rs) = code.result_slot {
        if rs >= code.local_count {
            return Err(format!("FLB verifier: '{}' result_slot {} out of bounds", code.name, rs));
        }
    }
    for r in &code.records {
        if r.field_order.len() != r.field_names.len() {
            return Err(format!("FLB verifier: record '{}' field_order/field_names mismatch", r.type_name));
        }
        let n = r.field_names.len();
        let mut seen = HashSet::with_capacity(n);
        for &fo in &r.field_order {
            if fo as usize >= n || !seen.insert(fo) {
                return Err(format!("FLB verifier: record '{}' invalid field_order", r.type_name));
            }
        }
    }
    let nops = code.ops.len();
    for (idx, &op) in code.ops.iter().enumerate() {
        match op {
            OpCode::LoadConst(i) => {
                if i as usize >= code.constants.len() {
                    return Err(format!("FLB verifier: '{}' LoadConst({}) out of bounds at ip {}", code.name, i, idx));
                }
            }
            OpCode::MakeClosure(i) => match code.constants.get(i as usize) {
                Some(Constant::Code(_)) => {}
                _ => return Err(format!("FLB verifier: '{}' MakeClosure({}) does not reference Code", code.name, i)),
            },
            OpCode::LoadLocal(s) | OpCode::StoreLocal(s) => {
                if s as usize >= code.local_count {
                    return Err(format!("FLB verifier: '{}' local slot {} out of bounds ({})", code.name, s, code.local_count));
                }
            }
            OpCode::LoadUpvalue(i) => {
                if i as usize >= code.upvalues.len() {
                    return Err(format!("FLB verifier: '{}' upvalue {} out of bounds", code.name, i));
                }
            }
            OpCode::LoadGlobal(g) | OpCode::StoreGlobal(g) => {
                if g as usize >= num_globals {
                    return Err(format!("FLB verifier: '{}' global {} out of bounds ({})", code.name, g, num_globals));
                }
            }
            OpCode::Jump(t) | OpCode::JumpIfFalse(t) | OpCode::JumpIfTrue(t) => {
                if t as usize > nops {
                    return Err(format!("FLB verifier: '{}' jump target {} out of bounds ({})", code.name, t, nops));
                }
            }
            OpCode::BuildRecord(i) => {
                if i as usize >= code.records.len() {
                    return Err(format!("FLB verifier: '{}' BuildRecord({}) out of bounds", code.name, i));
                }
            }
            OpCode::MakeVariant(i) => {
                if i as usize >= code.variants.len() {
                    return Err(format!("FLB verifier: '{}' MakeVariant({}) out of bounds", code.name, i));
                }
            }
            OpCode::CheckRequire(i) | OpCode::CheckEnsure(i) => {
                if i as usize >= code.contracts.len() {
                    return Err(format!("FLB verifier: '{}' contract index {} out of bounds", code.name, i));
                }
            }
            OpCode::EnterSandbox(i) => match code.constants.get(i as usize) {
                Some(Constant::Str(_)) => {}
                _ => return Err(format!("FLB verifier: '{}' EnterSandbox({}) does not reference Str spec", code.name, i)),
            },
            OpCode::ExitDryRun(i) => {
                if i as usize >= code.records.len() {
                    return Err(format!("FLB verifier: '{}' ExitDryRun({}) out of bounds", code.name, i));
                }
            }
            _ => {}
        }
    }
    for k in &code.constants {
        if let Constant::Code(sub) = k {
            verify_code(sub, num_globals, depth + 1)?;
        }
    }
    Ok(())
}

// ==================== Public Encode / Decode ====================

pub fn is_flb_bytes(data: &[u8]) -> bool {
    data.len() >= 4 && &data[0..4] == FLB_MAGIC
}

pub fn encode_flb(module: &CompiledModule, receipt_json: &str, result_type_id: u16) -> Result<Vec<u8>, String> {
    verify_bytecode(module)?;

    let mut pw = Writer::new();
    pw.u32(module.global_names.len() as u32);
    for g in &module.global_names { pw.str(g); }
    pw.u32(module.builtin_slots.len() as u32);
    for (n, s) in &module.builtin_slots { pw.str(n); pw.u32(*s as u32); }
    pw.u32(module.extern_slots.len() as u32);
    for (n, s) in &module.extern_slots { pw.str(n); pw.u32(*s as u32); }
    pw.code_object(&module.main_code);

    let payload = pw.buf;
    let digest = sha256_bytes(&payload);

    let mut hw = Writer::new();
    hw.buf.extend_from_slice(FLB_MAGIC);
    hw.u16(FLB_FORMAT_VERSION);
    hw.str(env!("CARGO_PKG_VERSION"));
    hw.str(receipt_json);
    hw.u16(result_type_id);
    hw.buf.extend_from_slice(&digest);
    hw.u32(payload.len() as u32);
    hw.buf.extend_from_slice(&payload);
    Ok(hw.buf)
}

/// Verifies an FLB2 bundle header, version, SHA-256 digest, and bytecode once,
/// returning `(payload_bytes, result_type_id)` for fast per-request decoding in `flow serve`.
pub fn extract_verified_flb(data: &[u8]) -> Result<(Vec<u8>, u16), String> {
    if !is_flb_bytes(data) {
        if data.len() >= 4 && &data[0..4] == b"FLB1" {
            return Err("Outdated FLB1 bytecode bundle; rebuild with `flow build` to emit FLB2".to_string());
        }
        return Err("Invalid FLB file: bad magic header (expected FLB2)".to_string());
    }
    let mut r = Reader::new(data);
    r.take(4)?; // magic
    let fmt_ver = r.u16()?;
    if fmt_ver != FLB_FORMAT_VERSION {
        return Err(format!("Unsupported FLB format version {} (expected {})", fmt_ver, FLB_FORMAT_VERSION));
    }
    let compiler_version = r.str()?;
    if compiler_version != env!("CARGO_PKG_VERSION") {
        return Err(format!(
            "FLB compiler version mismatch: bundle built with flow {}, runtime is {}",
            compiler_version,
            env!("CARGO_PKG_VERSION")
        ));
    }
    let _receipt_json = r.str()?;
    let result_type_id = r.u16()?;
    let expected_digest: [u8; 32] = r.take(32)?.try_into().unwrap();
    let payload_len = r.u32()? as usize;
    let payload = r.take(payload_len)?;
    if r.pos != data.len() {
        return Err("Trailing bytes detected in FLB file".to_string());
    }
    let actual_digest = sha256_bytes(payload);
    if actual_digest != expected_digest {
        return Err("FLB SHA-256 integrity check failed: bytecode has been tampered with or corrupted".to_string());
    }
    let module = decode_flb_payload(payload)?;
    verify_bytecode(&module)?;
    Ok((payload.to_vec(), result_type_id))
}

/// Deserializes an FLB2 payload whose SHA-256 integrity and bytecode were already verified.
pub fn decode_flb_payload(payload: &[u8]) -> Result<CompiledModule, String> {
    let mut pr = Reader::new(payload);
    let ng = pr.count("globals")?;
    let mut global_names = Vec::with_capacity(ng);
    for _ in 0..ng { global_names.push(pr.str()?); }
    let nb = pr.count("builtins")?;
    let mut builtin_slots = Vec::with_capacity(nb);
    for _ in 0..nb { builtin_slots.push((pr.str()?, pr.u32()? as usize)); }
    let ne = pr.count("externs")?;
    let mut extern_slots = Vec::with_capacity(ne);
    for _ in 0..ne { extern_slots.push((pr.str()?, pr.u32()? as usize)); }
    let main_code = Rc::new(pr.code_object(0)?);
    if pr.pos != payload.len() {
        return Err("Trailing bytes inside FLB payload".to_string());
    }
    Ok(CompiledModule { main_code, global_names, builtin_slots, extern_slots })
}

pub fn decode_flb(data: &[u8]) -> Result<FlbBundle, String> {
    if !is_flb_bytes(data) {
        if data.len() >= 4 && &data[0..4] == b"FLB1" {
            return Err("Outdated FLB1 bytecode bundle; rebuild with `flow build` to emit FLB2".to_string());
        }
        return Err("Invalid FLB file: bad magic header (expected FLB2)".to_string());
    }
    let mut r = Reader::new(data);
    r.take(4)?; // magic
    let fmt_ver = r.u16()?;
    if fmt_ver != FLB_FORMAT_VERSION {
        return Err(format!("Unsupported FLB format version {} (expected {})", fmt_ver, FLB_FORMAT_VERSION));
    }
    let compiler_version = r.str()?;
    if compiler_version != env!("CARGO_PKG_VERSION") {
        return Err(format!(
            "FLB compiler version mismatch: bundle built with flow {}, runtime is {}",
            compiler_version,
            env!("CARGO_PKG_VERSION")
        ));
    }
    let receipt_json = r.str()?;
    let result_type_id = r.u16()?;
    let expected_digest: [u8; 32] = r.take(32)?.try_into().unwrap();
    let payload_len = r.u32()? as usize;
    let payload = r.take(payload_len)?;
    if r.pos != data.len() {
        return Err("Trailing bytes detected in FLB file".to_string());
    }
    let actual_digest = sha256_bytes(payload);
    if actual_digest != expected_digest {
        return Err("FLB SHA-256 integrity check failed: bytecode has been tampered with or corrupted".to_string());
    }
    let module = decode_flb_payload(payload)?;
    verify_bytecode(&module)?;

    Ok(FlbBundle { compiler_version, receipt_json, result_type_id, module })
}

pub fn write_flb(path: impl AsRef<Path>, module: &CompiledModule, receipt_json: &str, result_type_id: u16) -> Result<(), String> {
    let bytes = encode_flb(module, receipt_json, result_type_id)?;
    fs::write(path.as_ref(), &bytes)
        .map_err(|e| format!("Failed writing FLB {}: {}", path.as_ref().display(), e))
}

pub fn read_flb(path: impl AsRef<Path>) -> Result<FlbBundle, String> {
    let bytes = fs::read(path.as_ref())
        .map_err(|e| format!("Failed reading FLB {}: {}", path.as_ref().display(), e))?;
    decode_flb(&bytes)
}
