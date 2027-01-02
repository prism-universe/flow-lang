//! Compact Copy bytecode instruction set with side tables for zero-clone dispatch.

use std::rc::Rc;

use crate::error::SourceSpan;

#[derive(Debug, Clone)]
pub enum Constant {
    Int(i64),
    Float(f64),
    Str(String),
    Bool(bool),
    Code(Rc<CodeObject>),
}

#[derive(Debug, Clone)]
pub struct RecordMeta {
    pub type_id: u32,
    pub type_name: String,
    pub field_order: Vec<u16>, // maps stack position -> canonical field index
    pub field_names: Vec<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct VariantMeta {
    pub type_id: u16,
    pub tag: u16,
    pub type_name: String,
    pub tag_name: String,
    pub has_payload: bool,
}

#[derive(Debug, Clone)]
pub struct ContractMeta {
    pub fn_name: String,
    pub span: SourceSpan,
}

#[derive(Debug, Clone, Copy)]
pub enum OpCode {
    LoadConst(u32),
    LoadUnit,
    Pop,

    LoadLocal(u16),
    StoreLocal(u16),
    LoadUpvalue(u16),
    LoadGlobal(u32),
    StoreGlobal(u32),
    MakeClosure(u32),

    Neg,
    Not,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,

    Jump(u32),
    JumpIfFalse(u32),
    JumpIfTrue(u32),

    BuildList(u32),
    IndexList,
    BuildRecord(u32),
    GetField(u16),

    MakeVariant(u32),
    CheckTag(u16, u16), // (type_id, tag)
    UnwrapPayload,
    TryUnwrap,

    Call(u16),
    TailCall(u16),
    Return,
    CheckRequire(u32),
    CheckEnsure(u32),
    LoadFuelUsed,
    MemoLookup,
    MemoStore,
    EnterSandbox(u32), // constant index holding JSON policy spec
    ExitSandbox,
    EnterDryRun,
    ExitDryRun(u32), // record meta index for DryRunResult<T>
}

#[derive(Debug, Clone)]
pub struct UpvalueSpec {
    pub is_local: bool,
    pub index: usize,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct CodeObject {
    pub name: String,
    pub arity: usize,
    pub local_count: usize,
    pub ops: Vec<OpCode>,
    pub spans: Vec<SourceSpan>,
    pub constants: Vec<Constant>,
    pub records: Vec<RecordMeta>,
    pub variants: Vec<VariantMeta>,
    pub contracts: Vec<ContractMeta>,
    pub upvalues: Vec<UpvalueSpec>,
    pub ensure_ip: Option<usize>,
    pub result_slot: Option<usize>,
}

impl CodeObject {
    pub fn new(name: impl Into<String>, arity: usize) -> Self {
        Self {
            name: name.into(),
            arity,
            local_count: 0,
            ops: Vec::new(),
            spans: Vec::new(),
            constants: Vec::new(),
            records: Vec::new(),
            variants: Vec::new(),
            contracts: Vec::new(),
            upvalues: Vec::new(),
            ensure_ip: None,
            result_slot: None,
        }
    }

    pub fn add_const(&mut self, val: Constant) -> u32 {
        for (i, existing) in self.constants.iter().enumerate() {
            let same = match (existing, &val) {
                (Constant::Int(a), Constant::Int(b)) => a == b,
                (Constant::Float(a), Constant::Float(b)) => a.to_bits() == b.to_bits(),
                (Constant::Str(a), Constant::Str(b)) => a == b,
                (Constant::Bool(a), Constant::Bool(b)) => a == b,
                _ => false,
            };
            if same {
                return i as u32;
            }
        }
        let idx = self.constants.len() as u32;
        self.constants.push(val);
        idx
    }

    pub fn add_record_meta(&mut self, meta: RecordMeta) -> u32 {
        let idx = self.records.len() as u32;
        self.records.push(meta);
        idx
    }

    pub fn add_variant_meta(&mut self, meta: VariantMeta) -> u32 {
        let idx = self.variants.len() as u32;
        self.variants.push(meta);
        idx
    }

    pub fn add_contract_meta(&mut self, meta: ContractMeta) -> u32 {
        let idx = self.contracts.len() as u32;
        self.contracts.push(meta);
        idx
    }

    pub fn emit(&mut self, op: OpCode, span: &SourceSpan) -> usize {
        let idx = self.ops.len();
        self.ops.push(op);
        self.spans.push(span.clone());
        idx
    }

    pub fn patch_jump(&mut self, idx: usize, target: usize) {
        let t = target as u32;
        match &mut self.ops[idx] {
            OpCode::Jump(x) | OpCode::JumpIfFalse(x) | OpCode::JumpIfTrue(x) => *x = t,
            _ => unreachable!("patch_jump called on non-jump opcode"),
        }
    }
}

pub fn disassemble(code: &CodeObject, indent: usize) -> String {
    let pad = "  ".repeat(indent);
    let mut lines = Vec::new();
    lines.push(format!(
        "{}== {} (arity={}, locals={}, upvalues={}) ==",
        pad,
        code.name,
        code.arity,
        code.local_count,
        code.upvalues.len()
    ));
    if !code.upvalues.is_empty() {
        let uvs: Vec<String> = code
            .upvalues
            .iter()
            .map(|u| format!("{}[{}]({})", if u.is_local { "local" } else { "upval" }, u.index, u.name))
            .collect();
        lines.push(format!("{}  upvalues: {}", pad, uvs.join(", ")));
    }
    if let (Some(eip), Some(rs)) = (code.ensure_ip, code.result_slot) {
        lines.push(format!("{}  ensure_ip: {:04}, result_slot: {}", pad, eip, rs));
    }
    let mut nested = Vec::new();
    for (ip, op) in code.ops.iter().enumerate() {
        let line_no = code.spans.get(ip).map(|s| s.line).unwrap_or(0);
        if let OpCode::MakeClosure(ci) | OpCode::LoadConst(ci) = op {
            if let Some(Constant::Code(sub)) = code.constants.get(*ci as usize) {
                nested.push(sub.clone());
            }
        }
        lines.push(format!("{}  {:04}  L{:4}  {:?}", pad, ip, line_no, op));
    }
    for sub in nested {
        lines.push(String::new());
        lines.push(disassemble(&sub, indent + 1));
    }
    lines.join("\n")
}
