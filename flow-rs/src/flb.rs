//! Proof-Carrying Bytecode (`.flb`) binary format with SHA-256 integrity,
//! explicit ABI version negotiation, optional Ed25519 provenance (`FSIG`), and strict verification.
//!
//! Layout (`FLB2`):
//!   - 4 bytes:  magic `b"FLB2"`
//!   - 2 bytes:  format version (little-endian `u16`, currently `2`)
//!   - string:   compiler version (`env!("CARGO_PKG_VERSION")`)
//!   - string:   embedded Trust Receipt JSON
//!   - u16:      `result_type_id`
//!   - 32 bytes: SHA-256 digest of `payload`
//!   - u32:      `payload.len()`
//!   - payload:  compact binary encoding of `CompiledModule` (zero external dependencies)
//! Optional signature trailer (`FSIG`, appended after `payload`):
//!   - 4 bytes:  magic `b"FSIG"`
//!   - 1 byte:   algorithm tag (`1` = Ed25519)
//!   - 32 bytes: raw Ed25519 public key
//!   - 64 bytes: Ed25519 signature over all preceding `FLB2` core bytes

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::rc::Rc;

use crate::bytecode::{CodeObject, Constant, ContractMeta, OpCode, RecordMeta, UpvalueSpec, VariantMeta};
use crate::compiler::CompiledModule;
use crate::error::SourceSpan;
use crate::stdlib::sha256_bytes;

pub const FLB_MAGIC: &[u8; 4] = b"FLB2";
pub const FLB_SIG_MAGIC: &[u8; 4] = b"FSIG";
pub const FLB_SIG_ALG_ED25519: u8 = 1;
pub const FLB_FORMAT_VERSION: u16 = 2;
pub const MIN_SUPPORTED_FLB_VERSION: u16 = 2;
const FSIG_TOTAL_LEN: usize = 4 + 1 + 32 + 64; // 101 bytes
const MAX_FLB_COLLECTION: usize = 1_000_000;
const MAX_FLB_DEPTH: usize = 32;

#[derive(Debug, Clone)]
pub struct FlbSignatureInfo {
    pub algorithm: String,
    pub pubkey_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone)]
pub struct FlbBundle {
    pub compiler_version: String,
    pub format_version: u16,
    pub receipt_json: String,
    pub result_type_id: u16,
    pub module: CompiledModule,
    pub signature: Option<FlbSignatureInfo>,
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

#[cfg(feature = "crypto")]
fn hex_to_bytes_raw(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.len() % 2 != 0 {
        return Err("Invalid hex length (must be even)".to_string());
    }
    let bytes = cleaned.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let nibble = |b: u8| -> Result<u8, String> {
            match b {
                b'0'..=b'9' => Ok(b - b'0'),
                b'a'..=b'f' => Ok(b - b'a' + 10),
                b'A'..=b'F' => Ok(b - b'A' + 10),
                _ => Err(format!("Invalid hex character: {:?}", b as char)),
            }
        };
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Ok(out)
}

fn check_flb_abi_header(data: &[u8]) -> Result<(), String> {
    if !is_flb_bytes(data) {
        if data.len() >= 4 && &data[0..4] == b"FLB1" {
            return Err(format!(
                "Outdated FLB1 bytecode bundle (format v1; runtime flow {} expects FLB2 format v{}). Migration: rebuild from source with `flow build <file.fl>`.",
                env!("CARGO_PKG_VERSION"),
                FLB_FORMAT_VERSION
            ));
        }
        return Err("Invalid FLB file: bad magic header (expected FLB2). Rebuild with `flow build <file.fl>`.".to_string());
    }
    Ok(())
}

fn check_flb_format_version(fmt_ver: u16) -> Result<(), String> {
    if fmt_ver < MIN_SUPPORTED_FLB_VERSION {
        return Err(format!(
            "Outdated FLB format version {} (minimum supported: {}, current: {}). Migration: rebuild from source with `flow build <file.fl>`.",
            fmt_ver, MIN_SUPPORTED_FLB_VERSION, FLB_FORMAT_VERSION
        ));
    }
    if fmt_ver > FLB_FORMAT_VERSION {
        return Err(format!(
            "Newer FLB format version {} is unsupported by flow {} (max supported: {}). Upgrade `flow` to run this bundle.",
            fmt_ver, env!("CARGO_PKG_VERSION"), FLB_FORMAT_VERSION
        ));
    }
    Ok(())
}

fn parse_optional_sig<'a>(
    tail: &'a [u8],
) -> Result<Option<(FlbSignatureInfo, &'a [u8], &'a [u8])>, String> {
    if tail.is_empty() {
        return Ok(None);
    }
    if tail.len() != FSIG_TOTAL_LEN || &tail[0..4] != FLB_SIG_MAGIC {
        return Err("Trailing or malformed bytes detected after FLB2 payload (expected end-of-file or 101-byte FSIG trailer)".to_string());
    }
    let alg = tail[4];
    if alg != FLB_SIG_ALG_ED25519 {
        return Err(format!("Unsupported FSIG signature algorithm tag {} (expected 1 = Ed25519)", alg));
    }
    let pubkey = &tail[5..37];
    let sig = &tail[37..101];
    Ok(Some((
        FlbSignatureInfo {
            algorithm: "ed25519".to_string(),
            pubkey_hex: crate::stdlib_pure::hex_encode(pubkey),
            signature_hex: crate::stdlib_pure::hex_encode(sig),
        },
        pubkey,
        sig,
    )))
}

/// Generates an Ed25519 keypair returning `(pkcs8_private_hex, raw_public_hex)`.
#[cfg(feature = "crypto")]
pub fn ed25519_keygen() -> Result<(String, String), String> {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    let doc = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
        .map_err(|_| "Failed generating Ed25519 keypair".to_string())?;
    let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref())
        .map_err(|_| "Failed parsing generated Ed25519 PKCS#8 key".to_string())?;
    Ok((
        crate::stdlib_pure::hex_encode(doc.as_ref()),
        crate::stdlib_pure::hex_encode(kp.public_key().as_ref()),
    ))
}

#[cfg(not(feature = "crypto"))]
pub fn ed25519_keygen() -> Result<(String, String), String> {
    Err("Feature 'crypto' not enabled in this build. Rebuild with: cargo build --release --features crypto".to_string())
}

/// Returns true if `data` ends with an `FSIG` signature trailer.
pub fn has_flb_signature(data: &[u8]) -> bool {
    data.len() >= FSIG_TOTAL_LEN
        && &data[data.len() - FSIG_TOTAL_LEN..data.len() - FSIG_TOTAL_LEN + 4] == FLB_SIG_MAGIC
}

/// Signs `flb_core` bytes with an Ed25519 PKCS#8 hex key and returns `flb_core || FSIG`.
/// Rejects invalid bundles and already-signed bundles to prevent double-signing.
#[cfg(feature = "crypto")]
pub fn sign_flb_bytes(flb_core: &[u8], pkcs8_hex: &str) -> Result<Vec<u8>, String> {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    if has_flb_signature(flb_core) {
        return Err("FLB bundle is already signed (refusing to double-sign)".to_string());
    }
    let decoded = decode_flb(flb_core)?;
    if decoded.signature.is_some() {
        return Err("FLB bundle is already signed (refusing to double-sign)".to_string());
    }
    let key_bytes = hex_to_bytes_raw(pkcs8_hex)?;
    let kp = Ed25519KeyPair::from_pkcs8(&key_bytes)
        .map_err(|_| "Invalid Ed25519 PKCS#8 private key".to_string())?;
    let sig = kp.sign(flb_core);
    let pk = kp.public_key().as_ref();
    if pk.len() != 32 || sig.as_ref().len() != 64 {
        return Err("Unexpected Ed25519 key/signature length".to_string());
    }
    let mut out = Vec::with_capacity(flb_core.len() + FSIG_TOTAL_LEN);
    out.extend_from_slice(flb_core);
    out.extend_from_slice(FLB_SIG_MAGIC);
    out.push(FLB_SIG_ALG_ED25519);
    out.extend_from_slice(pk);
    out.extend_from_slice(sig.as_ref());
    Ok(out)
}

#[cfg(not(feature = "crypto"))]
pub fn sign_flb_bytes(flb_core: &[u8], _pkcs8_hex: &str) -> Result<Vec<u8>, String> {
    if has_flb_signature(flb_core) {
        return Err("FLB bundle is already signed (refusing to double-sign)".to_string());
    }
    Err("Feature 'crypto' not enabled in this build. Rebuild with: cargo build --release --features crypto".to_string())
}

/// Verifies the embedded `FSIG` Ed25519 signature over the `FLB2` core bytes.
/// When `expected_pubkey_hex` is `Some`, also enforces exact signer public key equality.
#[cfg(feature = "crypto")]
pub fn verify_flb_signature(
    data: &[u8],
    expected_pubkey_hex: Option<&str>,
) -> Result<FlbSignatureInfo, String> {
    use aws_lc_rs::signature::{UnparsedPublicKey, ED25519};
    if data.len() < FSIG_TOTAL_LEN || &data[data.len() - FSIG_TOTAL_LEN..data.len() - FSIG_TOTAL_LEN + 4] != FLB_SIG_MAGIC {
        return Err("FLB bundle is unsigned (no FSIG Ed25519 trailer). Sign with `flow build --sign=<key>`.".to_string());
    }
    let core = &data[..data.len() - FSIG_TOTAL_LEN];
    let tail = &data[data.len() - FSIG_TOTAL_LEN..];
    let Some((info, pubkey, sig)) = parse_optional_sig(tail)? else {
        return Err("Missing FSIG signature block".to_string());
    };
    if let Some(exp_hex) = expected_pubkey_hex {
        let exp_bytes = hex_to_bytes_raw(exp_hex)?;
        if exp_bytes.len() != 32 {
            return Err("Expected Ed25519 public key must be 32 bytes (64 hex chars)".to_string());
        }
        if exp_bytes.as_slice() != pubkey {
            return Err(format!(
                "FLB signer public key mismatch: bundle signed by {}, expected {}",
                info.pubkey_hex,
                crate::stdlib_pure::hex_encode(&exp_bytes)
            ));
        }
    }
    UnparsedPublicKey::new(&ED25519, pubkey)
        .verify(core, sig)
        .map_err(|_| "FLB Ed25519 signature verification failed: bundle tampered or invalid signature".to_string())?;
    Ok(info)
}

#[cfg(not(feature = "crypto"))]
pub fn verify_flb_signature(
    _data: &[u8],
    _expected_pubkey_hex: Option<&str>,
) -> Result<FlbSignatureInfo, String> {
    Err("Feature 'crypto' not enabled in this build. Rebuild with: cargo build --release --features crypto".to_string())
}

/// Verifies an FLB2 bundle header, version, SHA-256 digest, and bytecode once,
/// returning `(payload_bytes, result_type_id)` for fast per-request decoding in `flow serve`.
pub fn extract_verified_flb(data: &[u8]) -> Result<(Vec<u8>, u16), String> {
    check_flb_abi_header(data)?;
    let mut r = Reader::new(data);
    r.take(4)?; // magic
    let fmt_ver = r.u16()?;
    check_flb_format_version(fmt_ver)?;
    let compiler_version = r.str()?;
    if compiler_version != env!("CARGO_PKG_VERSION") {
        return Err(format!(
            "FLB compiler version mismatch: bundle built with flow {}, runtime is {}. Migration: rebuild from source with `flow build <file.fl>`.",
            compiler_version,
            env!("CARGO_PKG_VERSION")
        ));
    }
    let _receipt_json = r.str()?;
    let result_type_id = r.u16()?;
    let expected_digest: [u8; 32] = r.take(32)?.try_into().unwrap();
    let payload_len = r.u32()? as usize;
    let payload = r.take(payload_len)?;
    let _ = parse_optional_sig(&data[r.pos..])?;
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
    check_flb_abi_header(data)?;
    let mut r = Reader::new(data);
    r.take(4)?; // magic
    let fmt_ver = r.u16()?;
    check_flb_format_version(fmt_ver)?;
    let compiler_version = r.str()?;
    if compiler_version != env!("CARGO_PKG_VERSION") {
        return Err(format!(
            "FLB compiler version mismatch: bundle built with flow {}, runtime is {}. Migration: rebuild from source with `flow build <file.fl>`.",
            compiler_version,
            env!("CARGO_PKG_VERSION")
        ));
    }
    let receipt_json = r.str()?;
    let result_type_id = r.u16()?;
    let expected_digest: [u8; 32] = r.take(32)?.try_into().unwrap();
    let payload_len = r.u32()? as usize;
    let payload = r.take(payload_len)?;
    let signature = parse_optional_sig(&data[r.pos..])?.map(|(info, _, _)| info);
    let actual_digest = sha256_bytes(payload);
    if actual_digest != expected_digest {
        return Err("FLB SHA-256 integrity check failed: bytecode has been tampered with or corrupted".to_string());
    }
    let module = decode_flb_payload(payload)?;
    verify_bytecode(&module)?;

    Ok(FlbBundle { compiler_version, format_version: fmt_ver, receipt_json, result_type_id, module, signature })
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
