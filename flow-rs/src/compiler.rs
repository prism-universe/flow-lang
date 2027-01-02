//! AST-to-bytecode compiler for Flow v0.5 (Copy opcodes, dense field indices, numeric ADT tags).

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::ast::*;
use crate::bytecode::{CodeObject, Constant, ContractMeta, OpCode, RecordMeta, UpvalueSpec, VariantMeta};
use crate::checker::VariantInfo;
use crate::contracts::ContractProof;
use crate::error::SourceSpan;
use crate::stdlib::ALL_BUILTIN_NAMES;
use crate::types::FlowType;

#[derive(Debug, Clone)]
pub struct CompiledModule {
    pub main_code: Rc<CodeObject>,
    pub global_names: Vec<String>,
    pub builtin_slots: Vec<(String, usize)>,
    pub extern_slots: Vec<(String, usize)>,
}

struct FnState {
    code: CodeObject,
    scopes: Vec<HashMap<String, (usize, Option<String>)>>, // (local_slot, optional record type name)
    next_local: usize,
}

impl FnState {
    fn new(name: impl Into<String>, arity: usize) -> Self {
        Self {
            code: CodeObject::new(name, arity),
            scopes: vec![HashMap::new()],
            next_local: 0,
        }
    }

    fn alloc_local(&mut self) -> usize {
        let s = self.next_local;
        self.next_local += 1;
        if self.next_local > self.code.local_count {
            self.code.local_count = self.next_local;
        }
        s
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    fn define_local(&mut self, name: &str) -> usize {
        let slot = self.alloc_local();
        self.scopes.last_mut().unwrap().insert(name.to_string(), (slot, None));
        slot
    }

    fn lookup_local(&self, name: &str) -> Option<usize> {
        for scope in self.scopes.iter().rev() {
            if let Some((s, _)) = scope.get(name) {
                return Some(*s);
            }
        }
        None
    }

    fn add_upvalue(&mut self, is_local: bool, index: usize, name: &str) -> usize {
        for (i, uv) in self.code.upvalues.iter().enumerate() {
            if uv.is_local == is_local && uv.index == index {
                return i;
            }
        }
        let idx = self.code.upvalues.len();
        self.code.upvalues.push(UpvalueSpec {
            is_local,
            index,
            name: name.to_string(),
        });
        idx
    }
}

#[derive(Debug)]
struct LoopTarget {
    continue_ip: usize,
    continue_patches: Vec<usize>,
    break_patches: Vec<usize>,
    result_slot: Option<usize>,
}

pub struct BytecodeCompiler {
    global_names: Vec<String>,
    global_slots: HashMap<String, usize>,
    builtin_slots: Vec<(String, usize)>,
    extern_slots: Vec<(String, usize)>,
    variant_infos: HashMap<String, VariantInfo>,
    enum_ids: HashMap<String, u16>,
    record_ids: HashMap<String, u32>,
    record_field_names: HashMap<String, Vec<String>>,
    record_field_indices: HashMap<String, HashMap<String, u16>>,
    record_field_types: HashMap<String, HashMap<String, FlowType>>,
    record_invariants: HashMap<String, Vec<Contract>>,
    proven_record_invariants: HashMap<(String, usize, usize), Vec<bool>>,
    proven_ensures: HashSet<(String, usize)>,
    in_ensure_clause: bool,
    loop_stack: Vec<LoopTarget>,
    frames: Vec<FnState>,
}

impl BytecodeCompiler {
    pub fn new(
        variant_infos: HashMap<String, VariantInfo>,
        record_fields: HashMap<String, HashMap<String, FlowType>>,
    ) -> Self {
        let mut enum_names: Vec<String> = variant_infos
            .values()
            .map(|v| v.enum_name.clone())
            .collect();
        enum_names.sort();
        enum_names.dedup();
        let enum_ids: HashMap<String, u16> = enum_names
            .into_iter()
            .enumerate()
            .map(|(i, n)| (n, i as u16))
            .collect();

        let mut rec_names: Vec<String> = record_fields.keys().cloned().collect();
        rec_names.sort();
        let mut record_ids = HashMap::new();
        let mut record_field_names = HashMap::new();
        let mut record_field_indices = HashMap::new();
        for (rid, rname) in rec_names.into_iter().enumerate() {
            let mut fnames: Vec<String> = record_fields[&rname].keys().cloned().collect();
            fnames.sort();
            let mut idx_map = HashMap::new();
            for (fi, fnm) in fnames.iter().enumerate() {
                idx_map.insert(fnm.clone(), fi as u16);
            }
            record_ids.insert(rname.clone(), rid as u32);
            record_field_names.insert(rname.clone(), fnames);
            record_field_indices.insert(rname, idx_map);
        }

        let mut c = Self {
            global_names: Vec::new(),
            global_slots: HashMap::new(),
            builtin_slots: Vec::new(),
            extern_slots: Vec::new(),
            variant_infos,
            enum_ids,
            record_ids,
            record_field_names,
            record_field_indices,
            record_field_types: record_fields,
            record_invariants: HashMap::new(),
            proven_record_invariants: HashMap::new(),
            proven_ensures: HashSet::new(),
            in_ensure_clause: false,
            loop_stack: Vec::new(),
            frames: Vec::new(),
        };
        for name in ALL_BUILTIN_NAMES {
            let slot = c.alloc_global(name);
            c.builtin_slots.push(((*name).to_string(), slot));
        }
        c
    }

    pub fn with_proofs(mut self, proofs: &[ContractProof]) -> Self {
        let mut ensure_counts: HashMap<String, usize> = HashMap::new();
        for p in proofs {
            if p.kind == "ensure" {
                let idx = ensure_counts.entry(p.fn_name.clone()).or_insert(0);
                if p.status == "proven" {
                    self.proven_ensures.insert((p.fn_name.clone(), *idx));
                }
                *idx += 1;
            }
        }
        self
    }

    pub fn with_proven_record_invariants(
        mut self,
        proven: &HashMap<(String, usize, usize), Vec<bool>>,
    ) -> Self {
        self.proven_record_invariants = proven.clone();
        self
    }

    fn alloc_global(&mut self, name: &str) -> usize {
        let slot = self.global_names.len();
        self.global_names.push(name.to_string());
        self.global_slots.insert(name.to_string(), slot);
        slot
    }

    fn cur(&mut self) -> &mut FnState {
        self.frames.last_mut().unwrap()
    }

    fn resolve_local_or_upvalue(&mut self, depth: usize, name: &str) -> Option<(bool, usize)> {
        if let Some(s) = self.frames[depth].lookup_local(name) {
            return Some((true, s));
        }
        if depth == 0 {
            return None;
        }
        let (is_parent_local, pidx) = self.resolve_local_or_upvalue(depth - 1, name)?;
        let uv = self.frames[depth].add_upvalue(is_parent_local, pidx, name);
        Some((false, uv))
    }

    fn resolve_top(&mut self, name: &str) -> Option<(bool, usize)> {
        let top = self.frames.len() - 1;
        self.resolve_local_or_upvalue(top, name)
    }

    /// Best-effort static field index lookup for dense O(1) GetField emission.
    fn resolve_field_idx(&self, target: &Expr, field: &str) -> u16 {
        if let Some(rname) = self.infer_record_name(target) {
            if let Some(m) = self.record_field_indices.get(&rname) {
                if let Some(idx) = m.get(field) {
                    return *idx;
                }
            }
        }
        // Fallback: prefer user-defined record types over built-in DryRunResult / HttpReq / HttpResp
        const BUILTINS: &[&str] = &["DryRunResult", "HttpReq", "HttpResp", "WsMsg"];
        for (rname, m) in &self.record_field_indices {
            if BUILTINS.contains(&rname.as_str()) {
                continue;
            }
            if let Some(idx) = m.get(field) {
                return *idx;
            }
        }
        for b in BUILTINS {
            if let Some(m) = self.record_field_indices.get(*b) {
                if let Some(idx) = m.get(field) {
                    return *idx;
                }
            }
        }
        0
    }

    fn infer_record_name(&self, expr: &Expr) -> Option<String> {
        match expr {
            Expr::RecordLit { type_name, .. } => Some(type_name.clone()),
            Expr::Field { target, field, .. } => {
                let parent = self.infer_record_name(target)?;
                match self.record_field_types.get(&parent)?.get(field)? {
                    FlowType::Record(r) | FlowType::RecordInst { name: r, .. } => Some(r.clone()),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    pub fn compile(mut self, program: &Program) -> CompiledModule {
        let mut fn_slot_map = HashMap::new();
        let mut num_fns = 0usize;
        for item in &program.items {
            match item {
                TopItem::Type(td) if !td.invariants.is_empty() => {
                    self.record_invariants.insert(td.name.clone(), td.invariants.clone());
                }
                TopItem::Fn(f) => {
                    let s = self.alloc_global(&f.name);
                    fn_slot_map.insert(f.name.clone(), s);
                    num_fns += 1;
                }
                TopItem::ExternFn(ext) => {
                    let s = self.alloc_global(&ext.name);
                    fn_slot_map.insert(ext.name.clone(), s);
                    let raw = self.alloc_global(&format!("__extern_raw_{}", ext.name));
                    self.extern_slots.push((ext.name.clone(), raw));
                    num_fns += 1;
                }
                _ => {}
            }
        }

        // Pre-pass: record exact field-index hints using program declarations
        let mut global_rec_hints: HashMap<String, String> = HashMap::new();
        let mut fn_ret_hints: HashMap<String, String> = HashMap::new();
        for item in &program.items {
            if let TopItem::Fn(f) = item {
                if let Some(TypeNode::Named { name, .. }) = &f.ret_type {
                    if self.record_ids.contains_key(name) {
                        fn_ret_hints.insert(f.name.clone(), name.clone());
                    }
                }
            } else if let TopItem::Let(l) = item {
                if let Some(TypeNode::Named { name, .. }) = &l.type_ann {
                    if self.record_ids.contains_key(name) {
                        global_rec_hints.insert(l.name.clone(), name.clone());
                    }
                } else if let Expr::RecordLit { type_name, .. } = &l.value {
                    global_rec_hints.insert(l.name.clone(), type_name.clone());
                }
            }
        }

        self.frames.push(FnState::new("<module>", 0));
        for _ in 0..(num_fns * 2) {
            self.cur().code.emit(OpCode::LoadUnit, &program.span);
        }

        let top_stmts_count = program
            .items
            .iter()
            .filter(|it| matches!(it, TopItem::Let(_) | TopItem::Expr(_)))
            .count();
        let mut seen_stmts = 0usize;
        let mut has_value = false;
        let mut fn_inits: Vec<(usize, Rc<CodeObject>, SourceSpan)> = Vec::new();

        // Store per-compiler record var hint map for compile-time GetField resolution
        let mut var_types = global_rec_hints;

        for item in &program.items {
            match item {
                TopItem::Type(_) | TopItem::Enum(_) | TopItem::Import(_) | TopItem::Test(_) => {}
                TopItem::ExternFn(ext) => {
                    let mut ext_vars = var_types.clone();
                    let raw_slot = self.extern_slots.iter().find(|(n, _)| n == &ext.name).unwrap().1;
                    let ecode = self.compile_extern_wrapper(ext, raw_slot, &mut ext_vars, &fn_ret_hints);
                    fn_inits.push((fn_slot_map[&ext.name], ecode, ext.span.clone()));
                }
                TopItem::Fn(f) => {
                    let mut fn_vars = var_types.clone();
                    for p in &f.params {
                        if let TypeNode::Named { name, .. } = &p.type_ann {
                            if self.record_ids.contains_key(name) {
                                fn_vars.insert(p.name.clone(), name.clone());
                            }
                        }
                    }
                    let fcode = self.compile_fn_decl(f, &mut fn_vars, &fn_ret_hints);
                    fn_inits.push((fn_slot_map[&f.name], fcode, f.span.clone()));
                }
                TopItem::Let(l) => {
                    seen_stmts += 1;
                    let is_last = seen_stmts == top_stmts_count;
                    self.compile_expr(&l.value, &mut var_types, &fn_ret_hints);
                    let slot = self.alloc_global(&l.name);
                    self.cur().code.emit(OpCode::StoreGlobal(slot as u32), &l.span);
                    if let Some(rn) = self.expr_rec_type(&l.value, &var_types, &fn_ret_hints) {
                        var_types.insert(l.name.clone(), rn);
                    }
                    if is_last {
                        self.cur().code.emit(OpCode::LoadUnit, &l.span);
                        has_value = true;
                    }
                }
                TopItem::Expr(e) => {
                    seen_stmts += 1;
                    let is_last = seen_stmts == top_stmts_count;
                    self.compile_expr(e, &mut var_types, &fn_ret_hints);
                    if is_last {
                        has_value = true;
                    } else {
                        self.cur().code.emit(OpCode::Pop, e.span());
                    }
                }
            }
        }

        for (i, (slot, fcode, span)) in fn_inits.into_iter().enumerate() {
            let ci = self.cur().code.add_const(Constant::Code(fcode));
            self.cur().code.ops[i * 2] = OpCode::MakeClosure(ci);
            self.cur().code.spans[i * 2] = span.clone();
            self.cur().code.ops[i * 2 + 1] = OpCode::StoreGlobal(slot as u32);
            self.cur().code.spans[i * 2 + 1] = span;
        }

        if !has_value {
            self.cur().code.emit(OpCode::LoadUnit, &program.span);
        }
        self.cur().code.emit(OpCode::Return, &program.span);

        let main_state = self.frames.pop().unwrap();
        CompiledModule {
            main_code: Rc::new(main_state.code),
            global_names: self.global_names,
            builtin_slots: self.builtin_slots,
            extern_slots: self.extern_slots,
        }
    }

    fn compile_extern_wrapper(
        &mut self,
        ext: &ExternFnDecl,
        raw_slot: usize,
        var_types: &mut HashMap<String, String>,
        fn_rets: &HashMap<String, String>,
    ) -> Rc<CodeObject> {
        self.frames.push(FnState::new(&ext.name, ext.params.len()));
        let mut pslots = Vec::new();
        for p in &ext.params {
            pslots.push(self.cur().define_local(&p.name));
        }
        for c in &ext.contracts {
            if c.kind == "require" {
                self.compile_expr(&c.expr, var_types, fn_rets);
                let cm = self.cur().code.add_contract_meta(ContractMeta {
                    fn_name: ext.name.clone(),
                    span: c.span.clone(),
                });
                self.cur().code.emit(OpCode::CheckRequire(cm), &c.span);
            }
        }
        self.cur().code.emit(OpCode::LoadGlobal(raw_slot as u32), &ext.span);
        for s in &pslots {
            self.cur().code.emit(OpCode::LoadLocal(*s as u16), &ext.span);
        }
        self.cur().code.emit(OpCode::Call(pslots.len() as u16), &ext.span);
        let ensures: Vec<&Contract> = ext.contracts.iter().filter(|c| c.kind == "ensure").collect();
        if !ensures.is_empty() {
            let rslot = self.cur().define_local("result");
            self.cur().code.result_slot = Some(rslot);
            self.cur().code.emit(OpCode::StoreLocal(rslot as u16), &ext.span);
            let eip = self.cur().code.ops.len();
            self.cur().code.ensure_ip = Some(eip);
            for c in ensures {
                self.compile_expr(&c.expr, var_types, fn_rets);
                let cm = self.cur().code.add_contract_meta(ContractMeta {
                    fn_name: ext.name.clone(),
                    span: c.span.clone(),
                });
                self.cur().code.emit(OpCode::CheckEnsure(cm), &c.span);
            }
            self.cur().code.emit(OpCode::LoadLocal(rslot as u16), &ext.span);
        }
        self.cur().code.emit(OpCode::Return, &ext.span);
        Rc::new(self.frames.pop().unwrap().code)
    }

    fn expr_rec_type(
        &self,
        expr: &Expr,
        var_types: &HashMap<String, String>,
        fn_rets: &HashMap<String, String>,
    ) -> Option<String> {
        match expr {
            Expr::RecordLit { type_name, .. } => Some(type_name.clone()),
            Expr::DryRun { .. } => Some("DryRunResult".to_string()),
            Expr::Ident { name, .. } => var_types.get(name).cloned(),
            Expr::Field { target, field, .. } => {
                let parent = self.expr_rec_type(target, var_types, fn_rets)?;
                match self.record_field_types.get(&parent)?.get(field)? {
                    FlowType::Record(r) | FlowType::RecordInst { name: r, .. } => Some(r.clone()),
                    _ => None,
                }
            }
            Expr::Call { callee, .. } => {
                if let Expr::Ident { name, .. } = callee.as_ref() {
                    fn_rets.get(name).cloned()
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn compile_fn_decl(
        &mut self,
        f: &FnDecl,
        var_types: &mut HashMap<String, String>,
        fn_rets: &HashMap<String, String>,
    ) -> Rc<CodeObject> {
        self.frames.push(FnState::new(&f.name, f.params.len()));
        for p in &f.params {
            self.cur().define_local(&p.name);
        }
        for c in &f.contracts {
            if c.kind == "require" {
                self.compile_expr(&c.expr, var_types, fn_rets);
                let cm = self.cur().code.add_contract_meta(ContractMeta {
                    fn_name: f.name.clone(),
                    span: c.span.clone(),
                });
                self.cur().code.emit(OpCode::CheckRequire(cm), &c.span);
            }
        }
        let ensures: Vec<&Contract> = f
            .contracts
            .iter()
            .filter(|c| c.kind == "ensure")
            .enumerate()
            .filter(|(idx, _)| !self.proven_ensures.contains(&(f.name.clone(), *idx)))
            .map(|(_, c)| c)
            .collect();
        // Self tail-call optimization is sound whenever no runtime `ensure` or `memo` hook must run on return.
        if f.is_memo {
            self.cur().code.emit(OpCode::MemoLookup, &f.span);
        }
        let tail_self = if ensures.is_empty() && !f.is_memo {
            Some((f.name.as_str(), f.params.len()))
        } else {
            None
        };
        self.compile_block_tail(&f.body, var_types, fn_rets, tail_self);
        if !ensures.is_empty() {
            let rslot = self.cur().define_local("result");
            self.cur().code.result_slot = Some(rslot);
            self.cur().code.emit(OpCode::StoreLocal(rslot as u16), &f.span);
            let eip = self.cur().code.ops.len();
            self.cur().code.ensure_ip = Some(eip);
            for c in ensures {
                let mut efree = HashSet::new();
                crate::contracts::collect_free_idents(&c.expr, &mut efree);
                let is_fuel = efree.contains("fuel");
                self.in_ensure_clause = true;
                self.compile_expr(&c.expr, var_types, fn_rets);
                self.in_ensure_clause = false;
                let cm = self.cur().code.add_contract_meta(ContractMeta {
                    fn_name: if is_fuel { format!("fuel {}", f.name) } else { f.name.clone() },
                    span: c.span.clone(),
                });
                self.cur().code.emit(OpCode::CheckEnsure(cm), &c.span);
            }
            self.cur().code.emit(OpCode::LoadLocal(rslot as u16), &f.span);
        }
        if f.is_memo {
            self.cur().code.emit(OpCode::MemoStore, &f.span);
        }
        self.cur().code.emit(OpCode::Return, &f.span);
        Rc::new(self.frames.pop().unwrap().code)
    }

    fn compile_lambda(
        &mut self,
        params: &[LambdaParam],
        body: &ArmBody,
        span: &SourceSpan,
        outer_vars: &HashMap<String, String>,
        fn_rets: &HashMap<String, String>,
    ) -> Rc<CodeObject> {
        let mut inner_vars = outer_vars.clone();
        self.frames.push(FnState::new("<lambda>", params.len()));
        for p in params {
            self.cur().define_local(&p.name);
            if let Some(TypeNode::Named { name, args, .. }) = &p.type_ann {
                if args.is_empty() && self.record_ids.contains_key(name) {
                    inner_vars.insert(p.name.clone(), name.clone());
                }
            }
        }
        match body {
            ArmBody::Block(b) => self.compile_block(b, &mut inner_vars, fn_rets),
            ArmBody::Expr(e) => self.compile_expr(e, &mut inner_vars, fn_rets),
        }
        self.cur().code.emit(OpCode::Return, span);
        Rc::new(self.frames.pop().unwrap().code)
    }

    fn compile_block(
        &mut self,
        block: &Block,
        var_types: &mut HashMap<String, String>,
        fn_rets: &HashMap<String, String>,
    ) {
        self.compile_block_tail(block, var_types, fn_rets, None);
    }

    fn compile_block_tail(
        &mut self,
        block: &Block,
        var_types: &mut HashMap<String, String>,
        fn_rets: &HashMap<String, String>,
        tail_self: Option<(&str, usize)>,
    ) {
        self.cur().push_scope();
        let saved_vars = var_types.clone();
        if block.items.is_empty() {
            self.cur().code.emit(OpCode::LoadUnit, &block.span);
        } else {
            let len = block.items.len();
            for (i, item) in block.items.iter().enumerate() {
                let is_last = i + 1 == len;
                match item {
                    BlockItem::Let(l) => {
                        self.compile_expr(&l.value, var_types, fn_rets);
                        let slot = self.cur().define_local(&l.name);
                        self.cur().code.emit(OpCode::StoreLocal(slot as u16), &l.span);
                        if let Some(rn) = self.expr_rec_type(&l.value, var_types, fn_rets) {
                            var_types.insert(l.name.clone(), rn);
                        }
                        if is_last {
                            self.cur().code.emit(OpCode::LoadUnit, &l.span);
                        }
                    }
                    BlockItem::Assign { name, value, span } => {
                        self.compile_expr(value, var_types, fn_rets);
                        if let Some((true, slot)) = self.resolve_top(name) {
                            self.cur().code.emit(OpCode::StoreLocal(slot as u16), span);
                        } else {
                            panic!("Unresolved mutable local during compilation: {}", name);
                        }
                        if let Some(rn) = self.expr_rec_type(value, var_types, fn_rets) {
                            var_types.insert(name.clone(), rn);
                        }
                        if is_last {
                            self.cur().code.emit(OpCode::LoadUnit, span);
                        }
                    }
                    BlockItem::Expr(e) => {
                        if is_last {
                            self.compile_expr_tail(e, var_types, fn_rets, tail_self);
                        } else {
                            self.compile_expr(e, var_types, fn_rets);
                            self.cur().code.emit(OpCode::Pop, e.span());
                        }
                    }
                }
            }
        }
        *var_types = saved_vars;
        self.cur().pop_scope();
    }

    fn compile_expr_tail(
        &mut self,
        expr: &Expr,
        var_types: &mut HashMap<String, String>,
        fn_rets: &HashMap<String, String>,
        tail_self: Option<(&str, usize)>,
    ) {
        let Some((self_name, arity)) = tail_self else {
            self.compile_expr(expr, var_types, fn_rets);
            return;
        };
        match expr {
            Expr::Block(b) => self.compile_block_tail(b, var_types, fn_rets, tail_self),
            Expr::If { cond, then_block, else_branch, span } => {
                self.compile_expr(cond, var_types, fn_rets);
                let j_else = self.cur().code.emit(OpCode::JumpIfFalse(0), span);
                self.compile_block_tail(then_block, var_types, fn_rets, tail_self);
                let j_end = self.cur().code.emit(OpCode::Jump(0), span);
                let else_ip = self.cur().code.ops.len();
                self.cur().code.patch_jump(j_else, else_ip);
                match else_branch {
                    None => {
                        self.cur().code.emit(OpCode::LoadUnit, span);
                    }
                    Some(ElseBranch::Block(b)) => self.compile_block_tail(b, var_types, fn_rets, tail_self),
                    Some(ElseBranch::If(e)) => self.compile_expr_tail(e, var_types, fn_rets, tail_self),
                }
                let end_ip = self.cur().code.ops.len();
                self.cur().code.patch_jump(j_end, end_ip);
            }
            Expr::Match { subject, arms, span } => {
                self.compile_expr(subject, var_types, fn_rets);
                let subj_slot = self.cur().alloc_local();
                self.cur().code.emit(OpCode::StoreLocal(subj_slot as u16), span);
                let mut end_jumps = Vec::new();
                for arm in arms {
                    self.cur().push_scope();
                    let mut fail_jumps = Vec::new();
                    self.compile_pattern(&arm.pattern, subj_slot, &mut fail_jumps);
                    match &arm.body {
                        ArmBody::Block(b) => self.compile_block_tail(b, var_types, fn_rets, tail_self),
                        ArmBody::Expr(e) => self.compile_expr_tail(e, var_types, fn_rets, tail_self),
                    }
                    end_jumps.push(self.cur().code.emit(OpCode::Jump(0), &arm.span));
                    self.cur().pop_scope();
                    let next_ip = self.cur().code.ops.len();
                    for j in fail_jumps {
                        self.cur().code.patch_jump(j, next_ip);
                    }
                }
                self.cur().code.emit(OpCode::LoadUnit, span);
                let end_ip = self.cur().code.ops.len();
                for j in end_jumps {
                    self.cur().code.patch_jump(j, end_ip);
                }
            }
            Expr::Call { callee, args, span } => {
                if let Expr::Ident { name, .. } = callee.as_ref() {
                    if name == self_name && args.len() == arity && self.resolve_top(name).is_none() {
                        for a in args {
                            self.compile_expr(a, var_types, fn_rets);
                        }
                        self.cur().code.emit(OpCode::TailCall(args.len() as u16), span);
                        return;
                    }
                }
                self.compile_expr(expr, var_types, fn_rets);
            }
            Expr::Pipe { left, target, span } => {
                match target.as_ref() {
                    Expr::Call { callee, args, .. } => {
                        if let Expr::Ident { name, .. } = callee.as_ref() {
                            if name == self_name && args.len() + 1 == arity && self.resolve_top(name).is_none() {
                                self.compile_expr(left, var_types, fn_rets);
                                for a in args {
                                    self.compile_expr(a, var_types, fn_rets);
                                }
                                self.cur().code.emit(OpCode::TailCall(arity as u16), span);
                                return;
                            }
                        }
                    }
                    Expr::Ident { name, .. } if name == self_name && arity == 1 && self.resolve_top(name).is_none() => {
                        self.compile_expr(left, var_types, fn_rets);
                        self.cur().code.emit(OpCode::TailCall(1), span);
                        return;
                    }
                    _ => {}
                }
                self.compile_expr(expr, var_types, fn_rets);
            }
            _ => self.compile_expr(expr, var_types, fn_rets),
        }
    }

    fn compile_var_load(&mut self, name: &str, span: &SourceSpan) {
        if let Some((is_local, idx)) = self.resolve_top(name) {
            let op = if is_local {
                OpCode::LoadLocal(idx as u16)
            } else {
                OpCode::LoadUpvalue(idx as u16)
            };
            self.cur().code.emit(op, span);
        } else if let Some(slot) = self.global_slots.get(name).copied() {
            self.cur().code.emit(OpCode::LoadGlobal(slot as u32), span);
        } else {
            panic!("Unresolved variable during compilation: {}", name);
        }
    }

    fn compile_expr(
        &mut self,
        expr: &Expr,
        var_types: &mut HashMap<String, String>,
        fn_rets: &HashMap<String, String>,
    ) {
        match expr {
            Expr::Int { value, span } => {
                let ci = self.cur().code.add_const(Constant::Int(*value));
                self.cur().code.emit(OpCode::LoadConst(ci), span);
            }
            Expr::Float { value, span } => {
                let ci = self.cur().code.add_const(Constant::Float(*value));
                self.cur().code.emit(OpCode::LoadConst(ci), span);
            }
            Expr::Str { value, span } => {
                let ci = self.cur().code.add_const(Constant::Str(value.clone()));
                self.cur().code.emit(OpCode::LoadConst(ci), span);
            }
            Expr::Bool { value, span } => {
                let ci = self.cur().code.add_const(Constant::Bool(*value));
                self.cur().code.emit(OpCode::LoadConst(ci), span);
            }
            Expr::Unit { span } => {
                self.cur().code.emit(OpCode::LoadUnit, span);
            }
            Expr::Ident { name, span } => {
                if self.in_ensure_clause && name == "fuel" && self.resolve_top("fuel").is_none() {
                    self.cur().code.emit(OpCode::LoadFuelUsed, span);
                    return;
                }
                let is_nullary_variant = self
                    .variant_infos
                    .get(name)
                    .map(|v| v.payload_type.is_none())
                    .unwrap_or(false);
                if is_nullary_variant && self.resolve_top(name).is_none() && !self.global_slots.contains_key(name) {
                    let vi = self.variant_infos[name].clone();
                    let tid = self.enum_ids[&vi.enum_name];
                    let vm = self.cur().code.add_variant_meta(VariantMeta {
                        type_id: tid,
                        tag: vi.tag_index as u16,
                        type_name: vi.enum_name,
                        tag_name: vi.name,
                        has_payload: false,
                    });
                    self.cur().code.emit(OpCode::MakeVariant(vm), span);
                } else {
                    self.compile_var_load(name, span);
                }
            }
            Expr::Block(b) => self.compile_block(b, var_types, fn_rets),
            Expr::Lambda { params, body, span, .. } => {
                let saved_loops = std::mem::take(&mut self.loop_stack);
                let lcode = self.compile_lambda(params, body, span, var_types, fn_rets);
                self.loop_stack = saved_loops;
                let ci = self.cur().code.add_const(Constant::Code(lcode));
                self.cur().code.emit(OpCode::MakeClosure(ci), span);
            }
            Expr::List { elements, span } => {
                for el in elements {
                    self.compile_expr(el, var_types, fn_rets);
                }
                self.cur().code.emit(OpCode::BuildList(elements.len() as u32), span);
            }
            Expr::For { var, iter, body, span } => {
                self.compile_for(var, iter, body, span, var_types, fn_rets);
            }
            Expr::Sandbox { options, body, span } => {
                let mut max_steps_expr: Option<&Expr> = None;
                let mut max_mem_expr: Option<&Expr> = None;
                let mut json_parts = Vec::new();
                for (k, v) in options {
                    if k == "max_steps" {
                        max_steps_expr = Some(v);
                    } else if k == "max_mem_mb" {
                        max_mem_expr = Some(v);
                    } else if let Expr::List { elements, .. } = v {
                        let strs: Vec<String> = elements
                            .iter()
                            .filter_map(|el| match el {
                                Expr::Str { value, .. } => Some(crate::error::json_escape(value)),
                                _ => None,
                            })
                            .collect();
                        json_parts.push(format!("{}:[{}]", crate::error::json_escape(k), strs.join(",")));
                    }
                }
                if let Some(ms) = max_steps_expr {
                    self.compile_expr(ms, var_types, fn_rets);
                    json_parts.push("\"has_max_steps\":true".to_string());
                }
                if let Some(mm) = max_mem_expr {
                    self.compile_expr(mm, var_types, fn_rets);
                    json_parts.push("\"has_max_mem_mb\":true".to_string());
                }
                let spec_json = format!("{{{}}}", json_parts.join(","));
                let ci = self.cur().code.add_const(Constant::Str(spec_json));
                self.cur().code.emit(OpCode::EnterSandbox(ci), span);
                self.compile_block(body, var_types, fn_rets);
                self.cur().code.emit(OpCode::ExitSandbox, span);
            }
            Expr::DryRun { body, span } => {
                self.cur().code.emit(OpCode::EnterDryRun, span);
                self.compile_block(body, var_types, fn_rets);
                let rid = self.record_ids.get("DryRunResult").copied().unwrap_or(0);
                let rm = self.cur().code.add_record_meta(RecordMeta {
                    type_id: rid,
                    type_name: "DryRunResult".to_string(),
                    field_order: vec![0, 1, 2],
                    field_names: vec!["effects".to_string(), "fuel".to_string(), "value".to_string()],
                });
                self.cur().code.emit(OpCode::ExitDryRun(rm), span);
            }
            Expr::Loop { max_iters, body, else_branch, span } => {
                self.compile_loop(max_iters, body, else_branch.as_ref(), span, var_types, fn_rets);
            }
            Expr::Break { value, span } => {
                let target_res = self.loop_stack.last().and_then(|t| t.result_slot);
                if let Some(v) = value {
                    self.compile_expr(v, var_types, fn_rets);
                    if let Some(rslot) = target_res {
                        self.cur().code.emit(OpCode::StoreLocal(rslot as u16), span);
                    } else {
                        self.cur().code.emit(OpCode::Pop, span);
                    }
                }
                let j = self.cur().code.emit(OpCode::Jump(0), span);
                self.loop_stack.last_mut().unwrap().break_patches.push(j);
                self.cur().code.emit(OpCode::LoadUnit, span);
            }
            Expr::Continue { span } => {
                let cip = self.loop_stack.last().unwrap().continue_ip;
                if cip == usize::MAX {
                    let j = self.cur().code.emit(OpCode::Jump(0), span);
                    self.loop_stack.last_mut().unwrap().continue_patches.push(j);
                } else {
                    self.cur().code.emit(OpCode::Jump(cip as u32), span);
                }
                self.cur().code.emit(OpCode::LoadUnit, span);
            }
            Expr::RecordLit { type_name, base, fields, span } => {
                let rid = self.record_ids[type_name];
                let canon_names = self.record_field_names[type_name].clone();
                let idx_map = self.record_field_indices[type_name].clone();
                let order = if let Some(bexpr) = base {
                    self.compile_expr(bexpr, var_types, fn_rets);
                    let base_slot = self.cur().alloc_local();
                    self.cur().code.emit(OpCode::StoreLocal(base_slot as u16), span);
                    let mut overrides: HashMap<&str, &Expr> = HashMap::new();
                    for f in fields {
                        overrides.insert(f.name.as_str(), &f.value);
                    }
                    let mut ord = Vec::with_capacity(canon_names.len());
                    for (fi, fname) in canon_names.iter().enumerate() {
                        ord.push(fi as u16);
                        if let Some(ov_expr) = overrides.get(fname.as_str()) {
                            self.compile_expr(ov_expr, var_types, fn_rets);
                        } else {
                            self.cur().code.emit(OpCode::LoadLocal(base_slot as u16), span);
                            self.cur().code.emit(OpCode::GetField(fi as u16), span);
                        }
                    }
                    ord
                } else {
                    let mut ord = Vec::with_capacity(fields.len());
                    for f in fields {
                        ord.push(idx_map[&f.name]);
                        self.compile_expr(&f.value, var_types, fn_rets);
                    }
                    ord
                };
                let rm = self.cur().code.add_record_meta(RecordMeta {
                    type_id: rid,
                    type_name: type_name.clone(),
                    field_order: order,
                    field_names: canon_names.clone(),
                });
                self.cur().code.emit(OpCode::BuildRecord(rm), span);

                // Emit runtime invariant checks for any invariants not statically proven.
                if let Some(invs) = self.record_invariants.get(type_name).cloned() {
                    let proven_flags = self
                        .proven_record_invariants
                        .get(&(span.file.clone(), span.line, span.col))
                        .cloned();
                    let need_check = invs.iter().enumerate().any(|(i, _)| {
                        !proven_flags.as_ref().and_then(|v| v.get(i)).copied().unwrap_or(false)
                    });
                    if need_check {
                        let rec_slot = self.cur().alloc_local();
                        self.cur().code.emit(OpCode::StoreLocal(rec_slot as u16), span);
                        self.cur().push_scope();
                        let mut inv_vars = var_types.clone();
                        for (fi, fname) in canon_names.iter().enumerate() {
                            let fs = self.cur().define_local(fname);
                            self.cur().code.emit(OpCode::LoadLocal(rec_slot as u16), span);
                            self.cur().code.emit(OpCode::GetField(fi as u16), span);
                            self.cur().code.emit(OpCode::StoreLocal(fs as u16), span);
                        }
                        for (i, inv) in invs.iter().enumerate() {
                            if proven_flags.as_ref().and_then(|v| v.get(i)).copied().unwrap_or(false) {
                                continue;
                            }
                            self.compile_expr(&inv.expr, &mut inv_vars, fn_rets);
                            let cm = self.cur().code.add_contract_meta(ContractMeta {
                                fn_name: format!("type {}", type_name),
                                span: inv.span.clone(),
                            });
                            self.cur().code.emit(OpCode::CheckRequire(cm), &inv.span);
                        }
                        self.cur().pop_scope();
                        self.cur().code.emit(OpCode::LoadLocal(rec_slot as u16), span);
                    }
                }
            }
            Expr::Field { target, field, span } => {
                let fidx = self
                    .expr_rec_type(target, var_types, fn_rets)
                    .and_then(|rn| self.record_field_indices.get(&rn)?.get(field).copied())
                    .unwrap_or_else(|| self.resolve_field_idx(target, field));
                self.compile_expr(target, var_types, fn_rets);
                self.cur().code.emit(OpCode::GetField(fidx), span);
            }
            Expr::Index { target, index, span } => {
                self.compile_expr(target, var_types, fn_rets);
                self.compile_expr(index, var_types, fn_rets);
                self.cur().code.emit(OpCode::IndexList, span);
            }
            Expr::Unary { op, operand, span } => {
                self.compile_expr(operand, var_types, fn_rets);
                self.cur().code.emit(if op == "!" { OpCode::Not } else { OpCode::Neg }, span);
            }
            Expr::Binary { op, left, right, span } => {
                if op == "&&" {
                    self.compile_expr(left, var_types, fn_rets);
                    let jf = self.cur().code.emit(OpCode::JumpIfFalse(0), span);
                    self.compile_expr(right, var_types, fn_rets);
                    let je = self.cur().code.emit(OpCode::Jump(0), span);
                    let f_ip = self.cur().code.ops.len();
                    self.cur().code.patch_jump(jf, f_ip);
                    let ci = self.cur().code.add_const(Constant::Bool(false));
                    self.cur().code.emit(OpCode::LoadConst(ci), span);
                    let e_ip = self.cur().code.ops.len();
                    self.cur().code.patch_jump(je, e_ip);
                    return;
                }
                if op == "||" {
                    self.compile_expr(left, var_types, fn_rets);
                    let jt = self.cur().code.emit(OpCode::JumpIfTrue(0), span);
                    self.compile_expr(right, var_types, fn_rets);
                    let je = self.cur().code.emit(OpCode::Jump(0), span);
                    let t_ip = self.cur().code.ops.len();
                    self.cur().code.patch_jump(jt, t_ip);
                    let ci = self.cur().code.add_const(Constant::Bool(true));
                    self.cur().code.emit(OpCode::LoadConst(ci), span);
                    let e_ip = self.cur().code.ops.len();
                    self.cur().code.patch_jump(je, e_ip);
                    return;
                }
                self.compile_expr(left, var_types, fn_rets);
                self.compile_expr(right, var_types, fn_rets);
                let opc = match op.as_str() {
                    "+" => OpCode::Add,
                    "-" => OpCode::Sub,
                    "*" => OpCode::Mul,
                    "/" => OpCode::Div,
                    "%" => OpCode::Mod,
                    "==" => OpCode::Eq,
                    "!=" => OpCode::Neq,
                    "<" => OpCode::Lt,
                    "<=" => OpCode::Lte,
                    ">" => OpCode::Gt,
                    ">=" => OpCode::Gte,
                    _ => unreachable!("unknown op {}", op),
                };
                self.cur().code.emit(opc, span);
            }
            Expr::If { cond, then_block, else_branch, span } => {
                self.compile_expr(cond, var_types, fn_rets);
                let j_else = self.cur().code.emit(OpCode::JumpIfFalse(0), span);
                self.compile_block(then_block, var_types, fn_rets);
                let j_end = self.cur().code.emit(OpCode::Jump(0), span);
                let else_ip = self.cur().code.ops.len();
                self.cur().code.patch_jump(j_else, else_ip);
                match else_branch {
                    None => {
                        self.cur().code.emit(OpCode::LoadUnit, span);
                    }
                    Some(ElseBranch::Block(b)) => self.compile_block(b, var_types, fn_rets),
                    Some(ElseBranch::If(e)) => self.compile_expr(e, var_types, fn_rets),
                }
                let end_ip = self.cur().code.ops.len();
                self.cur().code.patch_jump(j_end, end_ip);
            }
            Expr::Try { expr: inner, span } => {
                self.compile_expr(inner, var_types, fn_rets);
                self.cur().code.emit(OpCode::TryUnwrap, span);
            }
            Expr::Match { subject, arms, span } => self.compile_match(subject, arms, span, var_types, fn_rets),
            Expr::Call { callee, args, span } => {
                let refs: Vec<&Expr> = args.iter().collect();
                self.compile_call(callee, &refs, span, var_types, fn_rets);
            }
            Expr::Pipe { left, target, span } => match target.as_ref() {
                Expr::Call { callee, args, .. } => {
                    let mut all = Vec::with_capacity(args.len() + 1);
                    all.push(left.as_ref());
                    for a in args {
                        all.push(a);
                    }
                    self.compile_call(callee, &all, span, var_types, fn_rets);
                }
                other => self.compile_call(other, &[left.as_ref()], span, var_types, fn_rets),
            },
        }
    }

    fn compile_call(
        &mut self,
        callee: &Expr,
        args: &[&Expr],
        span: &SourceSpan,
        var_types: &mut HashMap<String, String>,
        fn_rets: &HashMap<String, String>,
    ) {
        if let Expr::Ident { name, .. } = callee {
            if args.len() == 1
                && self.variant_infos.contains_key(name)
                && self.resolve_top(name).is_none()
                && !self.global_slots.contains_key(name)
            {
                let vi = self.variant_infos[name].clone();
                let tid = self.enum_ids[&vi.enum_name];
                self.compile_expr(args[0], var_types, fn_rets);
                let vm = self.cur().code.add_variant_meta(VariantMeta {
                    type_id: tid,
                    tag: vi.tag_index as u16,
                    type_name: vi.enum_name,
                    tag_name: vi.name,
                    has_payload: true,
                });
                self.cur().code.emit(OpCode::MakeVariant(vm), span);
                return;
            }
        }
        self.compile_expr(callee, var_types, fn_rets);
        for a in args {
            self.compile_expr(a, var_types, fn_rets);
        }
        self.cur().code.emit(OpCode::Call(args.len() as u16), span);
    }

    fn compile_for(
        &mut self,
        var: &str,
        iter: &Expr,
        body: &Block,
        span: &SourceSpan,
        var_types: &mut HashMap<String, String>,
        fn_rets: &HashMap<String, String>,
    ) {
        // Zero-allocation counter fast path for `for i in range(a, b)` when `range` is unshadowed.
        let is_range_fast = match iter {
            Expr::Call { callee, args, .. } => {
                if let Expr::Ident { name, .. } = callee.as_ref() {
                    name == "range" && args.len() == 2 && self.resolve_top("range").is_none()
                } else {
                    false
                }
            }
            _ => false,
        };

        if is_range_fast {
            let Expr::Call { args, .. } = iter else { unreachable!() };
            self.compile_expr(&args[0], var_types, fn_rets);
            let idx_slot = self.cur().alloc_local();
            self.cur().code.emit(OpCode::StoreLocal(idx_slot as u16), span);
            self.compile_expr(&args[1], var_types, fn_rets);
            let end_slot = self.cur().alloc_local();
            self.cur().code.emit(OpCode::StoreLocal(end_slot as u16), span);

            let header_ip = self.cur().code.ops.len();
            self.cur().code.emit(OpCode::LoadLocal(idx_slot as u16), span);
            self.cur().code.emit(OpCode::LoadLocal(end_slot as u16), span);
            self.cur().code.emit(OpCode::Lt, span);
            let end_patch = self.cur().code.emit(OpCode::JumpIfFalse(0), span);

            self.cur().push_scope();
            let var_slot = self.cur().define_local(var);
            self.cur().code.emit(OpCode::LoadLocal(idx_slot as u16), span);
            self.cur().code.emit(OpCode::StoreLocal(var_slot as u16), span);
            self.loop_stack.push(LoopTarget {
                continue_ip: usize::MAX,
                continue_patches: Vec::new(),
                break_patches: Vec::new(),
                result_slot: None,
            });
            self.compile_block(body, var_types, fn_rets);
            self.cur().code.emit(OpCode::Pop, span);
            let target = self.loop_stack.pop().unwrap();
            self.cur().pop_scope();

            let cont_ip = self.cur().code.ops.len();
            for jp in target.continue_patches {
                self.cur().code.patch_jump(jp, cont_ip);
            }
            self.cur().code.emit(OpCode::LoadLocal(idx_slot as u16), span);
            let one_ci = self.cur().code.add_const(Constant::Int(1));
            self.cur().code.emit(OpCode::LoadConst(one_ci), span);
            self.cur().code.emit(OpCode::Add, span);
            self.cur().code.emit(OpCode::StoreLocal(idx_slot as u16), span);
            self.cur().code.emit(OpCode::Jump(header_ip as u32), span);

            let end_ip = self.cur().code.ops.len();
            self.cur().code.patch_jump(end_patch, end_ip);
            for bp in target.break_patches {
                self.cur().code.patch_jump(bp, end_ip);
            }
            self.cur().code.emit(OpCode::LoadUnit, span);
            return;
        }

        // General List<T> iteration.
        self.compile_expr(iter, var_types, fn_rets);
        let list_slot = self.cur().alloc_local();
        self.cur().code.emit(OpCode::StoreLocal(list_slot as u16), span);
        let len_global = self.global_slots["len"];
        self.cur().code.emit(OpCode::LoadGlobal(len_global as u32), span);
        self.cur().code.emit(OpCode::LoadLocal(list_slot as u16), span);
        self.cur().code.emit(OpCode::Call(1), span);
        let len_slot = self.cur().alloc_local();
        self.cur().code.emit(OpCode::StoreLocal(len_slot as u16), span);
        let idx_slot = self.cur().alloc_local();
        let zero_ci = self.cur().code.add_const(Constant::Int(0));
        self.cur().code.emit(OpCode::LoadConst(zero_ci), span);
        self.cur().code.emit(OpCode::StoreLocal(idx_slot as u16), span);

        let header_ip = self.cur().code.ops.len();
        self.cur().code.emit(OpCode::LoadLocal(idx_slot as u16), span);
        self.cur().code.emit(OpCode::LoadLocal(len_slot as u16), span);
        self.cur().code.emit(OpCode::Lt, span);
        let end_patch = self.cur().code.emit(OpCode::JumpIfFalse(0), span);

        self.cur().push_scope();
        let var_slot = self.cur().define_local(var);
        self.cur().code.emit(OpCode::LoadLocal(list_slot as u16), span);
        self.cur().code.emit(OpCode::LoadLocal(idx_slot as u16), span);
        self.cur().code.emit(OpCode::IndexList, span);
        self.cur().code.emit(OpCode::StoreLocal(var_slot as u16), span);
        self.loop_stack.push(LoopTarget {
            continue_ip: usize::MAX,
            continue_patches: Vec::new(),
            break_patches: Vec::new(),
            result_slot: None,
        });
        self.compile_block(body, var_types, fn_rets);
        self.cur().code.emit(OpCode::Pop, span);
        let target = self.loop_stack.pop().unwrap();
        self.cur().pop_scope();

        let cont_ip = self.cur().code.ops.len();
        for jp in target.continue_patches {
            self.cur().code.patch_jump(jp, cont_ip);
        }
        self.cur().code.emit(OpCode::LoadLocal(idx_slot as u16), span);
        let one_ci = self.cur().code.add_const(Constant::Int(1));
        self.cur().code.emit(OpCode::LoadConst(one_ci), span);
        self.cur().code.emit(OpCode::Add, span);
        self.cur().code.emit(OpCode::StoreLocal(idx_slot as u16), span);
        self.cur().code.emit(OpCode::Jump(header_ip as u32), span);

        let end_ip = self.cur().code.ops.len();
        self.cur().code.patch_jump(end_patch, end_ip);
        for bp in target.break_patches {
            self.cur().code.patch_jump(bp, end_ip);
        }
        self.cur().code.emit(OpCode::LoadUnit, span);
    }

    fn compile_loop(
        &mut self,
        max_iters: &Expr,
        body: &Block,
        else_branch: Option<&Block>,
        span: &SourceSpan,
        var_types: &mut HashMap<String, String>,
        fn_rets: &HashMap<String, String>,
    ) {
        self.compile_expr(max_iters, var_types, fn_rets);
        let rem_slot = self.cur().alloc_local();
        self.cur().code.emit(OpCode::StoreLocal(rem_slot as u16), span);
        // Reject negative dynamic `loop max` bounds loudly at runtime.
        self.cur().code.emit(OpCode::LoadLocal(rem_slot as u16), span);
        let zero_ci = self.cur().code.add_const(Constant::Int(0));
        self.cur().code.emit(OpCode::LoadConst(zero_ci), span);
        self.cur().code.emit(OpCode::Gte, span);
        let cm = self.cur().code.add_contract_meta(ContractMeta {
            fn_name: "loop max".to_string(),
            span: max_iters.span().clone(),
        });
        self.cur().code.emit(OpCode::CheckRequire(cm), max_iters.span());

        let result_slot = else_branch.map(|_| self.cur().alloc_local());

        let header_ip = self.cur().code.ops.len();
        self.cur().code.emit(OpCode::LoadLocal(rem_slot as u16), span);
        let z2 = self.cur().code.add_const(Constant::Int(0));
        self.cur().code.emit(OpCode::LoadConst(z2), span);
        self.cur().code.emit(OpCode::Gt, span);
        let else_patch = self.cur().code.emit(OpCode::JumpIfFalse(0), span);

        // Decrement at iteration entry so `continue` jumps straight to `header_ip` safely.
        self.cur().code.emit(OpCode::LoadLocal(rem_slot as u16), span);
        let one_ci = self.cur().code.add_const(Constant::Int(1));
        self.cur().code.emit(OpCode::LoadConst(one_ci), span);
        self.cur().code.emit(OpCode::Sub, span);
        self.cur().code.emit(OpCode::StoreLocal(rem_slot as u16), span);

        self.loop_stack.push(LoopTarget {
            continue_ip: header_ip,
            continue_patches: Vec::new(),
            break_patches: Vec::new(),
            result_slot,
        });
        self.compile_block(body, var_types, fn_rets);
        self.cur().code.emit(OpCode::Pop, span);
        let target = self.loop_stack.pop().unwrap();
        self.cur().code.emit(OpCode::Jump(header_ip as u32), span);

        let else_ip = self.cur().code.ops.len();
        self.cur().code.patch_jump(else_patch, else_ip);
        if let Some(eb) = else_branch {
            self.compile_block(eb, var_types, fn_rets);
        } else {
            self.cur().code.emit(OpCode::LoadUnit, span);
        }
        let j_after_else = self.cur().code.emit(OpCode::Jump(0), span);

        let break_ip = self.cur().code.ops.len();
        for bp in target.break_patches {
            self.cur().code.patch_jump(bp, break_ip);
        }
        if let Some(rslot) = result_slot {
            self.cur().code.emit(OpCode::LoadLocal(rslot as u16), span);
        } else {
            self.cur().code.emit(OpCode::LoadUnit, span);
        }

        let end_ip = self.cur().code.ops.len();
        self.cur().code.patch_jump(j_after_else, end_ip);
    }

    fn compile_match(
        &mut self,
        subject: &Expr,
        arms: &[MatchArm],
        span: &SourceSpan,
        var_types: &mut HashMap<String, String>,
        fn_rets: &HashMap<String, String>,
    ) {
        self.compile_expr(subject, var_types, fn_rets);
        let subj_slot = self.cur().alloc_local();
        self.cur().code.emit(OpCode::StoreLocal(subj_slot as u16), span);

        let mut end_jumps = Vec::new();
        for arm in arms {
            self.cur().push_scope();
            let mut fail_jumps = Vec::new();
            self.compile_pattern(&arm.pattern, subj_slot, &mut fail_jumps);
            match &arm.body {
                ArmBody::Block(b) => self.compile_block(b, var_types, fn_rets),
                ArmBody::Expr(e) => self.compile_expr(e, var_types, fn_rets),
            }
            end_jumps.push(self.cur().code.emit(OpCode::Jump(0), &arm.span));
            self.cur().pop_scope();
            let next_ip = self.cur().code.ops.len();
            for j in fail_jumps {
                self.cur().code.patch_jump(j, next_ip);
            }
        }
        self.cur().code.emit(OpCode::LoadUnit, span);
        let end_ip = self.cur().code.ops.len();
        for j in end_jumps {
            self.cur().code.patch_jump(j, end_ip);
        }
    }

    fn compile_pattern(&mut self, pat: &Pattern, val_slot: usize, fail_jumps: &mut Vec<usize>) {
        match pat {
            Pattern::Wildcard { .. } => {}
            Pattern::Ident { name, span } => {
                let is_nullary = self
                    .variant_infos
                    .get(name)
                    .map(|v| v.payload_type.is_none())
                    .unwrap_or(false);
                if is_nullary {
                    let vi = self.variant_infos[name].clone();
                    let tid = self.enum_ids[&vi.enum_name];
                    self.cur().code.emit(OpCode::LoadLocal(val_slot as u16), span);
                    self.cur().code.emit(OpCode::CheckTag(tid, vi.tag_index as u16), span);
                    fail_jumps.push(self.cur().code.emit(OpCode::JumpIfFalse(0), span));
                    return;
                }
                let slot = self.cur().define_local(name);
                self.cur().code.emit(OpCode::LoadLocal(val_slot as u16), span);
                self.cur().code.emit(OpCode::StoreLocal(slot as u16), span);
            }
            Pattern::Literal { value, span } => {
                self.cur().code.emit(OpCode::LoadLocal(val_slot as u16), span);
                let c = match value {
                    LiteralValue::Int(i) => Constant::Int(*i),
                    LiteralValue::Float(f) => Constant::Float(*f),
                    LiteralValue::Str(s) => Constant::Str(s.clone()),
                    LiteralValue::Bool(b) => Constant::Bool(*b),
                };
                let ci = self.cur().code.add_const(c);
                self.cur().code.emit(OpCode::LoadConst(ci), span);
                self.cur().code.emit(OpCode::Eq, span);
                fail_jumps.push(self.cur().code.emit(OpCode::JumpIfFalse(0), span));
            }
            Pattern::Variant { name, inner, span } => {
                let vi = self.variant_infos[name].clone();
                let tid = self.enum_ids[&vi.enum_name];
                self.cur().code.emit(OpCode::LoadLocal(val_slot as u16), span);
                self.cur().code.emit(OpCode::CheckTag(tid, vi.tag_index as u16), span);
                fail_jumps.push(self.cur().code.emit(OpCode::JumpIfFalse(0), span));
                if let Some(in_pat) = inner {
                    if !matches!(in_pat.as_ref(), Pattern::Wildcard { .. }) {
                        let inner_slot = self.cur().alloc_local();
                        self.cur().code.emit(OpCode::LoadLocal(val_slot as u16), span);
                        self.cur().code.emit(OpCode::UnwrapPayload, span);
                        self.cur().code.emit(OpCode::StoreLocal(inner_slot as u16), span);
                        self.compile_pattern(in_pat, inner_slot, fail_jumps);
                    }
                }
            }
        }
    }
}
