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
    proven_ensures: HashSet<(String, usize)>,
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
            proven_ensures: HashSet::new(),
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
        // Fallback: find unique record type containing this field name
        for (_rname, m) in &self.record_field_indices {
            if let Some(idx) = m.get(field) {
                return *idx;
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
        // Self tail-call optimization is sound whenever no runtime `ensure` must run after return.
        let tail_self = if ensures.is_empty() {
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
                self.compile_expr(&c.expr, var_types, fn_rets);
                let cm = self.cur().code.add_contract_meta(ContractMeta {
                    fn_name: f.name.clone(),
                    span: c.span.clone(),
                });
                self.cur().code.emit(OpCode::CheckEnsure(cm), &c.span);
            }
            self.cur().code.emit(OpCode::LoadLocal(rslot as u16), &f.span);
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
                let lcode = self.compile_lambda(params, body, span, var_types, fn_rets);
                let ci = self.cur().code.add_const(Constant::Code(lcode));
                self.cur().code.emit(OpCode::MakeClosure(ci), span);
            }
            Expr::List { elements, span } => {
                for el in elements {
                    self.compile_expr(el, var_types, fn_rets);
                }
                self.cur().code.emit(OpCode::BuildList(elements.len() as u32), span);
            }
            Expr::RecordLit { type_name, fields, span } => {
                let rid = self.record_ids[type_name];
                let canon_names = self.record_field_names[type_name].clone();
                let idx_map = self.record_field_indices[type_name].clone();
                let mut order = Vec::with_capacity(fields.len());
                for f in fields {
                    order.push(idx_map[&f.name]);
                    self.compile_expr(&f.value, var_types, fn_rets);
                }
                let rm = self.cur().code.add_record_meta(RecordMeta {
                    type_id: rid,
                    type_name: type_name.clone(),
                    field_order: order,
                    field_names: canon_names,
                });
                self.cur().code.emit(OpCode::BuildRecord(rm), span);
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
