//! Static type checker, generic ADT verifier, exhaustiveness checker & static contracts.

use std::collections::{HashMap, HashSet};

use crate::ast::*;
use crate::contracts::{
    collect_assigned_vars_block, eval_range_expr, fn_ensure_return_range, narrow_env,
    try_eval_static, verify_record_invariants_static, verify_static_call_contracts,
    verify_static_ensure_contracts, ContractProof, IntRange, StaticVal,
};
use crate::error::{FlowError, SourceSpan};
use crate::stdlib::{builtin_sig, is_core_builtin, std_module_for_builtin, std_module_names};
use crate::types::FlowType;

#[derive(Debug, Clone)]
pub struct VariantInfo {
    pub enum_name: String,
    pub tag_index: usize,
    pub name: String,
    pub payload_type: Option<FlowType>,
}

#[derive(Debug, Clone)]
pub struct TrustOverride {
    pub file: String,
    pub line: usize,
    pub col: usize,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct EnumInfo {
    pub name: String,
    pub type_params: Vec<String>,
    pub variants: Vec<VariantInfo>,
    pub variant_map: HashMap<String, VariantInfo>,
}

pub fn builtin_result_enum() -> EnumInfo {
    let ok_v = VariantInfo {
        enum_name: "Result".to_string(),
        tag_index: 0,
        name: "Ok".to_string(),
        payload_type: Some(FlowType::Var("T".to_string())),
    };
    let err_v = VariantInfo {
        enum_name: "Result".to_string(),
        tag_index: 1,
        name: "Err".to_string(),
        payload_type: Some(FlowType::Var("E".to_string())),
    };
    let mut vmap = HashMap::new();
    vmap.insert("Ok".to_string(), ok_v.clone());
    vmap.insert("Err".to_string(), err_v.clone());
    EnumInfo {
        name: "Result".to_string(),
        type_params: vec!["T".to_string(), "E".to_string()],
        variants: vec![ok_v, err_v],
        variant_map: vmap,
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct ExternSpec {
    pub name: String,
    pub binding: Option<String>,
    pub param_types: Vec<FlowType>,
    pub ret_type: FlowType,
}

#[derive(Clone)]
struct TypeEnv {
    scopes: Vec<HashMap<String, FlowType>>,
    mut_flags: Vec<HashMap<String, bool>>,
}

impl TypeEnv {
    fn new() -> Self {
        Self { scopes: vec![HashMap::new()], mut_flags: vec![HashMap::new()] }
    }
    fn push(&mut self) {
        self.scopes.push(HashMap::new());
        self.mut_flags.push(HashMap::new());
    }
    fn pop(&mut self) {
        self.scopes.pop();
        self.mut_flags.pop();
    }
    fn define(&mut self, name: impl Into<String>, ty: FlowType) {
        self.define_mut(name, ty, false);
    }
    fn define_mut(&mut self, name: impl Into<String>, ty: FlowType, is_mut: bool) {
        let n = name.into();
        self.scopes.last_mut().unwrap().insert(n.clone(), ty);
        self.mut_flags.last_mut().unwrap().insert(n, is_mut);
    }
    fn lookup(&self, name: &str) -> Option<&FlowType> {
        for scope in self.scopes.iter().rev() {
            if let Some(t) = scope.get(name) {
                return Some(t);
            }
        }
        None
    }
    fn lookup_with_meta(&self, name: &str) -> Option<(usize, &FlowType, bool)> {
        for idx in (0..self.scopes.len()).rev() {
            if let Some(t) = self.scopes[idx].get(name) {
                let is_mut = self.mut_flags[idx].get(name).copied().unwrap_or(false);
                return Some((idx, t, is_mut));
            }
        }
        None
    }
}

#[derive(Debug, Clone)]
struct LoopCtx {
    value_expected: Option<FlowType>,
    allows_value_break: bool,
}

fn match_type_vars(pattern: &FlowType, actual: &FlowType, mapping: &mut HashMap<String, FlowType>, span: &SourceSpan) -> Result<(), FlowError> {
    match (pattern, actual) {
        (FlowType::Var(name), act) => {
            if let Some(existing) = mapping.get(name) {
                if existing != act {
                    return Err(FlowError::new(
                        "TypeError",
                        "T002",
                        format!("Type mismatch: expected {}, got {}", existing, act),
                        Some(span.clone()),
                    ));
                }
            } else {
                mapping.insert(name.clone(), act.clone());
            }
            Ok(())
        }
        (FlowType::List(pe), FlowType::List(ae)) => match_type_vars(pe, ae, mapping, span),
        (FlowType::Map(pv), FlowType::Map(av)) => match_type_vars(pv, av, mapping, span),
        (FlowType::Enum { name: pn, type_args: pa }, FlowType::Enum { name: an, type_args: aa })
        | (FlowType::RecordInst { name: pn, type_args: pa }, FlowType::RecordInst { name: an, type_args: aa }) => {
            if pn != an || pa.len() != aa.len() {
                return Err(FlowError::new(
                    "TypeError",
                    "T002",
                    format!("Type mismatch: expected {}, got {}", pattern, actual),
                    Some(span.clone()),
                ));
            }
            for (p, a) in pa.iter().zip(aa.iter()) {
                match_type_vars(p, a, mapping, span)?;
            }
            Ok(())
        }
        (FlowType::Fn { params: pp, ret: pr }, FlowType::Fn { params: ap, ret: ar }) => {
            if pp.len() != ap.len() {
                return Err(FlowError::new(
                    "TypeError",
                    "T003",
                    format!("Expected function with {} parameter(s), got {}", pp.len(), ap.len()),
                    Some(span.clone()),
                ));
            }
            for (p, a) in pp.iter().zip(ap.iter()) {
                match_type_vars(p, a, mapping, span)?;
            }
            match_type_vars(pr, ar, mapping, span)
        }
        _ => {
            if pattern != actual {
                Err(FlowError::new(
                    "TypeError",
                    "T002",
                    format!("Type mismatch: expected {}, got {}", pattern, actual),
                    Some(span.clone()),
                ))
            } else {
                Ok(())
            }
        }
    }
}

pub struct TypeChecker {
    env: TypeEnv,
    pub fn_sigs: HashMap<String, (Vec<FlowType>, FlowType)>,
    fn_decls: HashMap<String, FnDecl>,
    pub extern_specs: HashMap<String, ExternSpec>,
    pub record_types: HashSet<String>,
    pub record_type_params: HashMap<String, Vec<String>>,
    pub record_fields: HashMap<String, HashMap<String, FlowType>>,
    pub record_invariants: HashMap<String, Vec<Contract>>,
    pub proven_record_invariants: HashMap<(String, usize, usize), Vec<bool>>,
    pub fn_type_params: HashMap<String, Vec<String>>,
    pub enum_defs: HashMap<String, EnumInfo>,
    pub variant_infos: HashMap<String, VariantInfo>,
    enabled_builtins: HashSet<String>,
    pub imported_std_modules: Vec<String>,
    pub last_expr_type: Option<FlowType>,
    current_fn_ret: Option<FlowType>,
    current_type_params: HashSet<String>,
    lambda_boundaries: Vec<usize>,
    loop_stack: Vec<LoopCtx>,
    static_env: HashMap<String, StaticVal>,
    range_env: HashMap<String, IntRange>,
    pub fn_ret_ranges: HashMap<String, IntRange>,
    pub contract_proofs: Vec<ContractProof>,
    pub taint_mode: String, // "error" | "warn" | "off"
    pub taint_warnings: Vec<String>,
    pub trust_overrides: Vec<TrustOverride>,
    taint_env: HashMap<String, bool>,
    sanitized_fns: HashSet<String>,
    in_memo_fn: bool,
}

impl TypeChecker {
    pub fn lookup_type(&self, name: &str) -> Option<&FlowType> {
        self.env.lookup(name)
    }

    pub fn new() -> Self {
        let res = builtin_result_enum();
        let mut enum_defs = HashMap::new();
        let variant_infos = res.variant_map.clone();
        enum_defs.insert("Result".to_string(), res);
        let mut enabled_builtins = HashSet::new();
        for name in crate::stdlib::CORE_BUILTIN_NAMES {
            enabled_builtins.insert((*name).to_string());
        }
        let mut record_types = HashSet::new();
        let mut record_type_params = HashMap::new();
        let mut record_fields = HashMap::new();
        // Built-in generic result record returned by `dry_run { ... }`.
        record_types.insert("DryRunResult".to_string());
        record_type_params.insert("DryRunResult".to_string(), vec!["T".to_string()]);
        let mut dr_fields = HashMap::new();
        dr_fields.insert("value".to_string(), FlowType::Var("T".to_string()));
        dr_fields.insert("effects".to_string(), FlowType::List(Box::new(FlowType::Str)));
        dr_fields.insert("fuel".to_string(), FlowType::Int);
        record_fields.insert("DryRunResult".to_string(), dr_fields);
        // Built-in HTTP request/response records for `flow serve`.
        record_types.insert("HttpReq".to_string());
        record_type_params.insert("HttpReq".to_string(), Vec::new());
        let mut hreq_fields = HashMap::new();
        hreq_fields.insert("method".to_string(), FlowType::Str);
        hreq_fields.insert("path".to_string(), FlowType::Str);
        hreq_fields.insert("query".to_string(), FlowType::Str);
        hreq_fields.insert("headers".to_string(), FlowType::Map(Box::new(FlowType::Str)));
        hreq_fields.insert("body".to_string(), FlowType::Str);
        hreq_fields.insert("request_id".to_string(), FlowType::Str);
        record_fields.insert("HttpReq".to_string(), hreq_fields);
        record_types.insert("HttpResp".to_string());
        record_type_params.insert("HttpResp".to_string(), Vec::new());
        let mut hresp_fields = HashMap::new();
        hresp_fields.insert("status".to_string(), FlowType::Int);
        hresp_fields.insert("headers".to_string(), FlowType::Map(Box::new(FlowType::Str)));
        hresp_fields.insert("body".to_string(), FlowType::Str);
        record_fields.insert("HttpResp".to_string(), hresp_fields);
        // Built-in WebSocket message record (auto-tainted in T025).
        record_types.insert("WsMsg".to_string());
        record_type_params.insert("WsMsg".to_string(), Vec::new());
        let mut ws_fields = HashMap::new();
        ws_fields.insert("text".to_string(), FlowType::Str);
        ws_fields.insert("path".to_string(), FlowType::Str);
        ws_fields.insert("request_id".to_string(), FlowType::Str);
        record_fields.insert("WsMsg".to_string(), ws_fields);
        Self {
            env: TypeEnv::new(),
            fn_sigs: HashMap::new(),
            fn_decls: HashMap::new(),
            extern_specs: HashMap::new(),
            record_types,
            record_type_params,
            record_fields,
            record_invariants: HashMap::new(),
            proven_record_invariants: HashMap::new(),
            fn_type_params: HashMap::new(),
            enum_defs,
            variant_infos,
            enabled_builtins,
            imported_std_modules: Vec::new(),
            last_expr_type: None,
            current_fn_ret: None,
            current_type_params: HashSet::new(),
            lambda_boundaries: Vec::new(),
            loop_stack: Vec::new(),
            static_env: HashMap::new(),
            range_env: HashMap::new(),
            fn_ret_ranges: HashMap::new(),
            contract_proofs: Vec::new(),
            taint_mode: "error".to_string(),
            taint_warnings: Vec::new(),
            trust_overrides: Vec::new(),
            taint_env: HashMap::new(),
            sanitized_fns: HashSet::new(),
            in_memo_fn: false,
        }
    }

    pub fn check(&mut self, program: &Program) -> Result<(), FlowError> {
        // Pass 0: activate imported std/* modules
        for item in &program.items {
            if let TopItem::Import(imp) = item {
                if let Some(names) = std_module_names(&imp.path) {
                    self.imported_std_modules.push(imp.path.clone());
                    for n in names {
                        self.enabled_builtins.insert((*n).to_string());
                    }
                }
            }
        }

        let reserved = ["Int", "Float", "String", "Bool", "Unit", "List", "Result", "Ok", "Err"];
        let mut type_decls = Vec::new();
        let mut enum_decls = Vec::new();

        // Pass 1a: pre-register record & enum names
        for item in &program.items {
            match item {
                TopItem::Type(td) => {
                    if self.record_types.contains(&td.name) || self.enum_defs.contains_key(&td.name) || reserved.contains(&td.name.as_str()) {
                        return Err(FlowError::new("TypeError", "T004", format!("Duplicate or reserved type name {:?}", td.name), Some(td.span.clone())));
                    }
                    let tp_set: HashSet<&String> = td.type_params.iter().collect();
                    if tp_set.len() != td.type_params.len() {
                        return Err(FlowError::new("TypeError", "T004", format!("Duplicate type parameter in type {:?}", td.name), Some(td.span.clone())));
                    }
                    self.record_types.insert(td.name.clone());
                    self.record_type_params.insert(td.name.clone(), td.type_params.clone());
                    type_decls.push(td.clone());
                }
                TopItem::Enum(ed) => {
                    if self.record_types.contains(&ed.name) || self.enum_defs.contains_key(&ed.name) || reserved.contains(&ed.name.as_str()) {
                        return Err(FlowError::new("TypeError", "T004", format!("Duplicate or reserved type name {:?}", ed.name), Some(ed.span.clone())));
                    }
                    let tp_set: HashSet<&String> = ed.type_params.iter().collect();
                    if tp_set.len() != ed.type_params.len() {
                        return Err(FlowError::new("TypeError", "T004", format!("Duplicate type parameter in enum {:?}", ed.name), Some(ed.span.clone())));
                    }
                    self.enum_defs.insert(ed.name.clone(), EnumInfo {
                        name: ed.name.clone(),
                        type_params: ed.type_params.clone(),
                        variants: Vec::new(),
                        variant_map: HashMap::new(),
                    });
                    enum_decls.push(ed.clone());
                }
                _ => {}
            }
        }

        // Pass 1b: resolve record fields
        for td in &type_decls {
            let tp_scope: HashSet<String> = td.type_params.iter().cloned().collect();
            let mut fields = HashMap::new();
            for f in &td.fields {
                if fields.contains_key(&f.name) {
                    return Err(FlowError::new("TypeError", "T004", format!("Duplicate field {:?} in type {:?}", f.name, td.name), Some(f.span.clone())));
                }
                fields.insert(f.name.clone(), self.resolve_type(&f.type_ann, &tp_scope)?);
            }
            self.record_fields.insert(td.name.clone(), fields);
        }

        // Pass 1c: resolve enum variants
        for ed in &enum_decls {
            let tp_scope: HashSet<String> = ed.type_params.iter().cloned().collect();
            let mut variants = Vec::new();
            let mut vmap = HashMap::new();
            for (tag_idx, v) in ed.variants.iter().enumerate() {
                if vmap.contains_key(&v.name) || self.variant_infos.contains_key(&v.name) {
                    return Err(FlowError::new("TypeError", "T004", format!("Duplicate variant name {:?}", v.name), Some(v.span.clone())));
                }
                let pt = match &v.payload_type {
                    Some(node) => Some(self.resolve_type(node, &tp_scope)?),
                    None => None,
                };
                let vi = VariantInfo {
                    enum_name: ed.name.clone(),
                    tag_index: tag_idx,
                    name: v.name.clone(),
                    payload_type: pt,
                };
                variants.push(vi.clone());
                vmap.insert(v.name.clone(), vi.clone());
                self.variant_infos.insert(v.name.clone(), vi);
            }
            if variants.is_empty() {
                return Err(FlowError::new("TypeError", "T004", format!("Enum {:?} must declare at least one variant", ed.name), Some(ed.span.clone())));
            }
            self.enum_defs.insert(ed.name.clone(), EnumInfo {
                name: ed.name.clone(),
                type_params: ed.type_params.clone(),
                variants,
                variant_map: vmap,
            });
        }

        // Pass 1d: reject direct non-indirected record cycles
        for td in &type_decls {
            self.check_direct_record_cycle(&td.name, &mut HashSet::new(), &td.span)?;
        }

        // Pass 1e: type-check record invariants (with all record fields in scope)
        for td in &type_decls {
            if td.invariants.is_empty() {
                continue;
            }
            let ftypes = self.record_fields[&td.name].clone();
            let saved_tp = std::mem::replace(&mut self.current_type_params, td.type_params.iter().cloned().collect());
            self.env.push();
            for (fname, fty) in &ftypes {
                self.env.define(fname, fty.clone());
            }
            let inv_res = (|| -> Result<(), FlowError> {
                for inv in &td.invariants {
                    let ct = self.check_expr(&inv.expr, Some(&FlowType::Bool))?;
                    if ct != FlowType::Bool {
                        return Err(FlowError::new(
                            "TypeError",
                            "T005",
                            format!("Record invariant in '{}' must evaluate to Bool, got {}", td.name, ct),
                            Some(inv.expr.span().clone()),
                        ));
                    }
                    if expr_constructs_record(&inv.expr, &td.name) {
                        return Err(FlowError::new(
                            "TypeError",
                            "T017",
                            format!("Record invariant in '{}' cannot construct '{}'", td.name, td.name),
                            Some(inv.expr.span().clone()),
                        ));
                    }
                }
                Ok(())
            })();
            self.env.pop();
            self.current_type_params = saved_tp;
            inv_res?;
            self.record_invariants.insert(td.name.clone(), td.invariants.clone());
        }

        // Pass 2: register top-level fn and extern fn signatures
        for item in &program.items {
            match item {
                TopItem::Fn(f) => {
                    if self.fn_sigs.contains_key(&f.name) || self.enabled_builtins.contains(&f.name) || self.variant_infos.contains_key(&f.name) {
                        return Err(FlowError::new("TypeError", "T004", format!("Duplicate function definition {:?}", f.name), Some(f.span.clone())));
                    }
                    let tp_set: HashSet<&String> = f.type_params.iter().collect();
                    if tp_set.len() != f.type_params.len() {
                        return Err(FlowError::new("TypeError", "T004", format!("Duplicate type parameter in function {:?}", f.name), Some(f.span.clone())));
                    }
                    let tp_scope: HashSet<String> = f.type_params.iter().cloned().collect();
                    let mut ptypes = Vec::new();
                    for p in &f.params {
                        ptypes.push(self.resolve_type(&p.type_ann, &tp_scope)?);
                    }
                    let ret = match &f.ret_type {
                        Some(n) => self.resolve_type(n, &tp_scope)?,
                        None => FlowType::Unit,
                    };
                    self.env.define(&f.name, FlowType::Fn { params: ptypes.clone(), ret: Box::new(ret.clone()) });
                    self.fn_sigs.insert(f.name.clone(), (ptypes, ret));
                    self.fn_type_params.insert(f.name.clone(), f.type_params.clone());
                    self.fn_decls.insert(f.name.clone(), f.clone());
                    if f.contracts.iter().any(|c| c.kind == "ensure") {
                        self.sanitized_fns.insert(f.name.clone());
                    }
                }
                TopItem::ExternFn(ext) => {
                    if self.fn_sigs.contains_key(&ext.name) || self.enabled_builtins.contains(&ext.name) || self.variant_infos.contains_key(&ext.name) {
                        return Err(FlowError::new("TypeError", "T004", format!("Duplicate extern function definition {:?}", ext.name), Some(ext.span.clone())));
                    }
                    let mut ptypes = Vec::new();
                    for p in &ext.params {
                        let pt = self.resolve_type(&p.type_ann, &HashSet::new())?;
                        if self.contains_fn_type(&pt) {
                            return Err(FlowError::new("TypeError", "T019", format!("Closures cannot cross extern fn boundary (parameter '{}' of '{}')", p.name, ext.name), Some(p.span.clone())));
                        }
                        ptypes.push(pt);
                    }
                    let ret = self.resolve_type(&ext.ret_type, &HashSet::new())?;
                    if self.contains_fn_type(&ret) {
                        return Err(FlowError::new("TypeError", "T019", format!("Closures cannot cross extern fn boundary (return type of '{}')", ext.name), Some(ext.ret_type.span().clone())));
                    }
                    self.env.define(&ext.name, FlowType::Fn { params: ptypes.clone(), ret: Box::new(ret.clone()) });
                    self.fn_sigs.insert(ext.name.clone(), (ptypes.clone(), ret.clone()));
                    self.extern_specs.insert(ext.name.clone(), ExternSpec {
                        name: ext.name.clone(),
                        binding: ext.binding.clone(),
                        param_types: ptypes,
                        ret_type: ret,
                    });
                }
                _ => {}
            }
        }

        // Pass 3: type-check items
        for item in &program.items {
            match item {
                TopItem::Type(_) | TopItem::Enum(_) | TopItem::Import(_) => {}
                TopItem::ExternFn(ext) => self.check_extern_contracts(ext)?,
                TopItem::Fn(f) => self.check_fn_decl(f)?,
                TopItem::Test(t) => {
                    self.check_block(&t.body, None)?;
                }
                TopItem::Let(l) => {
                    if l.is_mut {
                        return Err(FlowError::new(
                            "TypeError",
                            "T020",
                            format!("Top-level binding '{}' cannot be declared 'mut'", l.name),
                            Some(l.span.clone()),
                        )
                        .with_hint("Use 'let mut' inside a function or block so module state stays immutable."));
                    }
                    self.check_let_decl(l)?;
                    self.last_expr_type = Some(FlowType::Unit);
                }
                TopItem::Expr(e) => {
                    let ty = self.check_expr(e, None)?;
                    self.last_expr_type = Some(ty);
                }
            }
        }

        // Pass 4: enforce `pure fn` and `memo fn` transitive effect purity & cacheability.
        let has_pure_or_memo = program
            .items
            .iter()
            .any(|it| matches!(it, TopItem::Fn(f) if f.is_pure || f.is_memo));
        if has_pure_or_memo {
            let eff_map = crate::effects::infer_effects(program);
            for item in &program.items {
                let TopItem::Fn(f) = item else { continue };
                if !f.is_pure && !f.is_memo {
                    continue;
                }
                if let Some(effs) = eff_map.get(&f.name) {
                    if !effs.is_empty() {
                        let label = if f.is_memo { "memo fn" } else { "pure fn" };
                        return Err(FlowError::new(
                            "TypeError",
                            "T023",
                            format!(
                                "{} '{}' performs forbidden effect(s): {}",
                                label,
                                f.name,
                                effs.join(", ")
                            ),
                            Some(f.span.clone()),
                        )
                        .with_hint("Remove side effects or drop the 'pure'/'memo' modifier."));
                    }
                }
                if let Some((ptypes, ret)) = self.fn_sigs.get(&f.name) {
                    if ptypes.iter().any(|t| self.contains_fn_type(t)) {
                        let code = if f.is_memo { "T024" } else { "T023" };
                        return Err(FlowError::new(
                            "TypeError",
                            code,
                            format!(
                                "{} '{}' cannot accept function/closure parameters",
                                if f.is_memo { "memo fn" } else { "pure fn" },
                                f.name
                            ),
                            Some(f.span.clone()),
                        ));
                    }
                    if f.is_memo && self.contains_fn_type(ret) {
                        return Err(FlowError::new(
                            "TypeError",
                            "T024",
                            format!("memo fn '{}' cannot return a function/closure value", f.name),
                            Some(f.span.clone()),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn contains_fn_type(&self, ty: &FlowType) -> bool {
        match ty {
            FlowType::Fn { .. } => true,
            FlowType::List(el) => self.contains_fn_type(el),
            FlowType::Map(v) => self.contains_fn_type(v),
            FlowType::Enum { type_args, .. } => type_args.iter().any(|a| self.contains_fn_type(a)),
            FlowType::Record(name) => self
                .record_fields
                .get(name)
                .map(|m| m.values().any(|ft| self.contains_fn_type(ft)))
                .unwrap_or(false),
            FlowType::RecordInst { name, type_args } => {
                if type_args.iter().any(|a| self.contains_fn_type(a)) {
                    return true;
                }
                let mapping: HashMap<String, FlowType> = self
                    .record_type_params
                    .get(name)
                    .map(|tps| tps.iter().cloned().zip(type_args.iter().cloned()).collect())
                    .unwrap_or_default();
                self.record_fields
                    .get(name)
                    .map(|m| m.values().any(|ft| self.contains_fn_type(&ft.substitute(&mapping))))
                    .unwrap_or(false)
            }
            _ => false,
        }
    }

    fn check_direct_record_cycle(&self, name: &str, visiting: &mut HashSet<String>, span: &SourceSpan) -> Result<(), FlowError> {
        if visiting.contains(name) {
            return Err(FlowError::new(
                "TypeError",
                "T017",
                format!("Direct recursive cycle in record type {:?}", name),
                Some(span.clone()),
            )
            .with_hint("Wrap recursive references in List<T> or Result<T, E>."));
        }
        visiting.insert(name.to_string());
        if let Some(fields) = self.record_fields.get(name) {
            for fty in fields.values() {
                match fty {
                    FlowType::Record(rname) => {
                        self.check_direct_record_cycle(rname, visiting, span)?;
                    }
                    FlowType::RecordInst { name: rname, type_args } => {
                        self.check_direct_record_cycle(rname, visiting, span)?;
                        for ta in type_args {
                            self.check_direct_record_cycle_ty(ta, visiting, span)?;
                        }
                    }
                    _ => {}
                }
            }
        }
        visiting.remove(name);
        Ok(())
    }

    fn check_direct_record_cycle_ty(&self, ty: &FlowType, visiting: &mut HashSet<String>, span: &SourceSpan) -> Result<(), FlowError> {
        match ty {
            FlowType::Record(rname) => self.check_direct_record_cycle(rname, visiting, span),
            FlowType::RecordInst { name: rname, type_args } => {
                self.check_direct_record_cycle(rname, visiting, span)?;
                for ta in type_args {
                    self.check_direct_record_cycle_ty(ta, visiting, span)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub fn resolve_type(&self, node: &TypeNode, tp_scope: &HashSet<String>) -> Result<FlowType, FlowError> {
        match node {
            TypeNode::Fn { params, ret, .. } => {
                let mut ps = Vec::new();
                for p in params {
                    ps.push(self.resolve_type(p, tp_scope)?);
                }
                Ok(FlowType::Fn {
                    params: ps,
                    ret: Box::new(self.resolve_type(ret, tp_scope)?),
                })
            }
            TypeNode::Named { name, args, span } => {
                if tp_scope.contains(name) && args.is_empty() {
                    return Ok(FlowType::Var(name.clone()));
                }
                match name.as_str() {
                    "Int" if args.is_empty() => Ok(FlowType::Int),
                    "Float" if args.is_empty() => Ok(FlowType::Float),
                    "String" if args.is_empty() => Ok(FlowType::Str),
                    "Bool" if args.is_empty() => Ok(FlowType::Bool),
                    "Unit" if args.is_empty() => Ok(FlowType::Unit),
                    "List" => {
                        if args.len() != 1 {
                            return Err(FlowError::new("TypeError", "T003", format!("Type 'List' expects 1 type argument, got {}", args.len()), Some(span.clone())));
                        }
                        Ok(FlowType::List(Box::new(self.resolve_type(&args[0], tp_scope)?)))
                    }
                    "Map" => {
                        if args.len() != 2 {
                            return Err(FlowError::new("TypeError", "T003", format!("Type 'Map' expects 2 type arguments: Map<String, V>, got {}", args.len()), Some(span.clone())));
                        }
                        let kt = self.resolve_type(&args[0], tp_scope)?;
                        if kt != FlowType::Str {
                            return Err(FlowError::new("TypeError", "T002", format!("Map key type must be String in v0.5, got {}", kt), Some(args[0].span().clone())));
                        }
                        Ok(FlowType::Map(Box::new(self.resolve_type(&args[1], tp_scope)?)))
                    }
                    _ if self.enum_defs.contains_key(name) => {
                        let edef = &self.enum_defs[name];
                        if args.len() != edef.type_params.len() {
                            return Err(FlowError::new("TypeError", "T003", format!("Type '{}' expects {} type argument(s), got {}", name, edef.type_params.len(), args.len()), Some(span.clone())));
                        }
                        let mut rargs = Vec::new();
                        for a in args {
                            rargs.push(self.resolve_type(a, tp_scope)?);
                        }
                        Ok(FlowType::Enum { name: name.clone(), type_args: rargs })
                    }
                    _ if self.record_types.contains(name) => {
                        let expected_arity = self
                            .record_type_params
                            .get(name)
                            .map(|v| v.len())
                            .unwrap_or(0);
                        if args.len() != expected_arity {
                            return Err(FlowError::new(
                                "TypeError",
                                "T003",
                                format!("Record type '{}' expects {} type argument(s), got {}", name, expected_arity, args.len()),
                                Some(span.clone()),
                            ));
                        }
                        if args.is_empty() {
                            Ok(FlowType::Record(name.clone()))
                        } else {
                            let mut rargs = Vec::new();
                            for a in args {
                                rargs.push(self.resolve_type(a, tp_scope)?);
                            }
                            Ok(FlowType::RecordInst { name: name.clone(), type_args: rargs })
                        }
                    }
                    _ => Err(FlowError::new("TypeError", "T001", format!("Unknown type {:?}", name), Some(span.clone()))),
                }
            }
        }
    }

    fn check_extern_contracts(&mut self, ext: &ExternFnDecl) -> Result<(), FlowError> {
        let (ptypes, ret) = self.fn_sigs[&ext.name].clone();
        self.env.push();
        for (p, ty) in ext.params.iter().zip(ptypes.iter()) {
            self.env.define(&p.name, ty.clone());
        }
        let saved_ret = self.current_fn_ret.take();
        let res = (|| -> Result<(), FlowError> {
            for c in &ext.contracts {
                self.env.push();
                if c.kind == "ensure" {
                    self.env.define("result", ret.clone());
                }
                let ct = self.check_expr(&c.expr, Some(&FlowType::Bool))?;
                self.env.pop();
                if ct != FlowType::Bool {
                    return Err(FlowError::new("TypeError", "T005", format!("Contract '{}' must evaluate to Bool, got {}", c.kind, ct), Some(c.expr.span().clone())));
                }
            }
            Ok(())
        })();
        self.env.pop();
        self.current_fn_ret = saved_ret;
        res
    }

    fn check_fn_decl(&mut self, f: &FnDecl) -> Result<(), FlowError> {
        let (ptypes, ret) = self.fn_sigs[&f.name].clone();
        self.env.push();
        let saved_taint = std::mem::take(&mut self.taint_env);
        for (p, ty) in f.params.iter().zip(ptypes.iter()) {
            self.env.define(&p.name, ty.clone());
            // Auto-taint `req: HttpReq` and `msg: WsMsg` parameters so network inputs cannot bypass T025!
            if matches!(ty, FlowType::Record(r) if r == "HttpReq" || r == "WsMsg") {
                self.taint_env.insert(p.name.clone(), true);
            }
        }
        let saved_ret = self.current_fn_ret.take();
        let saved_tp = std::mem::replace(&mut self.current_type_params, f.type_params.iter().cloned().collect());
        let saved_static = std::mem::take(&mut self.static_env);
        let saved_ranges = std::mem::take(&mut self.range_env);
        let saved_memo = std::mem::replace(&mut self.in_memo_fn, f.is_memo);
        let res = (|| -> Result<(), FlowError> {
            for c in &f.contracts {
                self.env.push();
                if c.kind == "ensure" {
                    self.env.define("result", ret.clone());
                    self.env.define("fuel", FlowType::Int);
                }
                let ct = self.check_expr(&c.expr, Some(&FlowType::Bool))?;
                self.env.pop();
                if ct != FlowType::Bool {
                    return Err(FlowError::new("TypeError", "T005", format!("Contract '{}' must evaluate to Bool, got {}", c.kind, ct), Some(c.expr.span().clone())));
                }
                if c.kind == "require" {
                    narrow_env(&c.expr, true, &mut self.range_env);
                }
            }
            self.current_fn_ret = Some(ret.clone());
            let body_ty = self.check_block(&f.body, Some(&ret))?;
            if body_ty != ret {
                let mut err = FlowError::new("TypeError", "T002", format!("Function '{}' must return {}, got {}", f.name, ret, body_ty), Some(f.body.span.clone()));
                if f.ret_type.is_none() {
                    err = err.with_hint(format!("Add '-> {}' to the function signature of '{}'.", body_ty, f.name));
                }
                return Err(err);
            }
            let proofs = verify_static_ensure_contracts(f)?;
            self.contract_proofs.extend(proofs);
            if ret == FlowType::Int {
                let rr = fn_ensure_return_range(f);
                if rr != IntRange::top() {
                    self.fn_ret_ranges.insert(f.name.clone(), rr);
                }
            }
            Ok(())
        })();
        self.env.pop();
        self.current_fn_ret = saved_ret;
        self.current_type_params = saved_tp;
        self.static_env = saved_static;
        self.range_env = saved_ranges;
        self.taint_env = saved_taint;
        self.in_memo_fn = saved_memo;
        res
    }

    fn check_let_decl(&mut self, decl: &LetDecl) -> Result<(), FlowError> {
        let expected = match &decl.type_ann {
            Some(n) => Some(self.resolve_type(n, &self.current_type_params)?),
            None => None,
        };
        let val_ty = self.check_expr(&decl.value, expected.as_ref())?;
        if let Some(exp) = &expected {
            if &val_ty != exp {
                return Err(FlowError::new("TypeError", "T002", format!("Cannot bind {} to '{}: {}'", val_ty, decl.name, exp), Some(decl.value.span().clone())));
            }
        }
        self.env.define_mut(&decl.name, expected.unwrap_or(val_ty), decl.is_mut);
        let tainted = self.expr_is_tainted(&decl.value);
        if tainted {
            self.taint_env.insert(decl.name.clone(), true);
        } else {
            self.taint_env.remove(&decl.name);
        }
        let sv = try_eval_static(&decl.value, &self.static_env);
        if sv != StaticVal::Unknown {
            self.static_env.insert(decl.name.clone(), sv);
        } else {
            self.static_env.remove(&decl.name);
        }
        let rng = match &decl.value {
            Expr::Call { callee, .. } => {
                if let Expr::Ident { name, .. } = callee.as_ref() {
                    self.fn_ret_ranges.get(name).copied().unwrap_or_else(IntRange::top)
                } else {
                    eval_range_expr(&decl.value, &self.range_env)
                }
            }
            _ => eval_range_expr(&decl.value, &self.range_env),
        };
        self.range_env.insert(decl.name.clone(), rng);
        Ok(())
    }

    fn check_assign(&mut self, name: &str, value: &Expr, span: &SourceSpan) -> Result<(), FlowError> {
        let Some((scope_idx, ty_ref, is_mut)) = self.env.lookup_with_meta(name) else {
            return Err(FlowError::new(
                "TypeError",
                "T007",
                format!("Undefined identifier '{}'", name),
                Some(span.clone()),
            ));
        };
        let target_ty = ty_ref.clone();
        if !is_mut {
            return Err(FlowError::new(
                "TypeError",
                "T020",
                format!("Cannot reassign immutable variable '{}'", name),
                Some(span.clone()),
            )
            .with_hint(format!("Declare it as 'let mut {} = ...' to allow local reassignment.", name)));
        }
        if let Some(&boundary) = self.lambda_boundaries.last() {
            if scope_idx < boundary {
                return Err(FlowError::new(
                    "TypeError",
                    "T021",
                    format!("Closure cannot assign to captured mutable variable '{}'", name),
                    Some(span.clone()),
                )
                .with_hint("Pass values explicitly or return the updated value from the closure."));
            }
        }
        let vt = self.check_expr(value, Some(&target_ty))?;
        if vt != target_ty {
            return Err(FlowError::new(
                "TypeError",
                "T002",
                format!("Cannot assign {} to '{}: {}'", vt, name, target_ty),
                Some(value.span().clone()),
            ));
        }
        let sv = try_eval_static(value, &self.static_env);
        if sv != StaticVal::Unknown {
            self.static_env.insert(name.to_string(), sv);
        } else {
            self.static_env.remove(name);
        }
        let rng = eval_range_expr(value, &self.range_env);
        self.range_env.insert(name.to_string(), rng);
        if self.expr_is_tainted(value) {
            self.taint_env.insert(name.to_string(), true);
        } else {
            self.taint_env.remove(name);
        }
        Ok(())
    }

    fn widen_mutated(&mut self, vars: &HashSet<String>) {
        for v in vars {
            self.static_env.remove(v);
            self.range_env.insert(v.clone(), IntRange::top());
        }
    }

    fn check_block(&mut self, block: &Block, expected: Option<&FlowType>) -> Result<FlowType, FlowError> {
        self.env.push();
        let saved_static = self.static_env.clone();
        let saved_ranges = self.range_env.clone();
        let res = (|| -> Result<FlowType, FlowError> {
            let mut last = FlowType::Unit;
            let len = block.items.len();
            for (idx, item) in block.items.iter().enumerate() {
                let is_last = idx + 1 == len;
                match item {
                    BlockItem::Let(l) => {
                        self.check_let_decl(l)?;
                        if is_last {
                            last = FlowType::Unit;
                        }
                    }
                    BlockItem::Assign { name, value, span } => {
                        self.check_assign(name, value, span)?;
                        if is_last {
                            last = FlowType::Unit;
                        }
                    }
                    BlockItem::Expr(e) => {
                        let t = self.check_expr(e, if is_last { expected } else { None })?;
                        if is_last {
                            last = t;
                        }
                    }
                }
            }
            Ok(last)
        })();
        self.env.pop();
        self.static_env = saved_static;
        self.range_env = saved_ranges;
        let mut mutated = HashSet::new();
        collect_assigned_vars_block(block, &mut mutated);
        let outer_mutated: HashSet<String> = mutated
            .into_iter()
            .filter(|v| self.env.lookup(v).is_some())
            .collect();
        self.widen_mutated(&outer_mutated);
        res
    }

    fn check_expr(&mut self, expr: &Expr, expected: Option<&FlowType>) -> Result<FlowType, FlowError> {
        match expr {
            Expr::Int { .. } => Ok(FlowType::Int),
            Expr::Float { .. } => Ok(FlowType::Float),
            Expr::Str { .. } => Ok(FlowType::Str),
            Expr::Bool { .. } => Ok(FlowType::Bool),
            Expr::Unit { .. } => Ok(FlowType::Unit),
            Expr::Ident { name, span } => {
                if let Some((scope_idx, t, is_mut)) = self.env.lookup_with_meta(name) {
                    if is_mut {
                        if let Some(&boundary) = self.lambda_boundaries.last() {
                            if scope_idx < boundary {
                                return Err(FlowError::new(
                                    "TypeError",
                                    "T021",
                                    format!("Closure cannot capture mutable variable '{}'", name),
                                    Some(span.clone()),
                                )
                                .with_hint("Copy into an immutable `let` binding before capturing it in a closure."));
                            }
                        }
                    }
                    if self.fn_type_params.get(name).map(|v| !v.is_empty()).unwrap_or(false) {
                        return Err(FlowError::new(
                            "TypeError",
                            "T006",
                            format!("Generic function '{}' must be called directly", name),
                            Some(span.clone()),
                        ));
                    }
                    return Ok(t.clone());
                }
                if self.variant_infos.contains_key(name) {
                    return self.check_nullary_variant(name, expected, span);
                }
                if self.enabled_builtins.contains(name) {
                    let sig = builtin_sig(name).unwrap();
                    if sig.type_params.is_empty() {
                        return Ok(FlowType::Fn { params: sig.params, ret: Box::new(sig.ret) });
                    }
                    return Err(FlowError::new("TypeError", "T006", format!("Polymorphic builtin '{}' must be called directly", name), Some(span.clone())));
                }
                if let Some(mod_name) = std_module_for_builtin(name) {
                    return Err(FlowError::new("TypeError", "T007", format!("Builtin '{}' requires importing {:?}", name, mod_name), Some(span.clone()))
                        .with_hint(format!("Add `import \"{}\"` at the top of your file.", mod_name)));
                }
                let hint = if name == "Unit" {
                    "Use '()' for the Unit value."
                } else {
                    "Check spelling or declare it with 'let' before use."
                };
                let mut err = FlowError::new("TypeError", "T007", format!("Undefined identifier '{}'", name), Some(span.clone())).with_hint(hint);
                if name == "Unit" {
                    err = err.with_replacement("()");
                }
                Err(err)
            }
            Expr::List { elements, span } => {
                if elements.is_empty() {
                    if let Some(FlowType::List(el)) = expected {
                        if !el.has_unresolved_var() {
                            return Ok(FlowType::List(el.clone()));
                        }
                    }
                    return Err(FlowError::new("TypeError", "T008", "Cannot infer element type of empty list '[]'", Some(span.clone()))
                        .with_hint("Add a type annotation, e.g. 'let xs: List<Int> = []'."));
                }
                let el_exp = match expected {
                    Some(FlowType::List(el)) => Some(el.as_ref()),
                    _ => None,
                };
                let first_ty = self.check_expr(&elements[0], el_exp)?;
                for el in &elements[1..] {
                    let t = self.check_expr(el, Some(&first_ty))?;
                    if t != first_ty {
                        return Err(FlowError::new("TypeError", "T002", format!("List elements must share one type: expected {}, got {}", first_ty, t), Some(el.span().clone())));
                    }
                }
                Ok(FlowType::List(Box::new(first_ty)))
            }
            Expr::Unary { op, operand, span } => {
                let ot = self.check_expr(operand, None)?;
                if op == "!" {
                    if ot != FlowType::Bool {
                        return Err(FlowError::new("TypeError", "T002", format!("Operator '!' requires Bool, got {}", ot), Some(span.clone())));
                    }
                    Ok(FlowType::Bool)
                } else {
                    if !matches!(ot, FlowType::Int | FlowType::Float) {
                        return Err(FlowError::new("TypeError", "T002", format!("Unary '-' requires Int or Float, got {}", ot), Some(span.clone())));
                    }
                    Ok(ot)
                }
            }
            Expr::Binary { op, left, right, span } => self.check_binary(op, left, right, span),
            Expr::Block(b) => self.check_block(b, expected),
            Expr::If { cond, then_block, else_branch, span } => {
                let ct = self.check_expr(cond, Some(&FlowType::Bool))?;
                if ct != FlowType::Bool {
                    return Err(FlowError::new("TypeError", "T002", format!("'if' condition must be Bool, got {}", ct), Some(cond.span().clone())));
                }
                let saved_r = self.range_env.clone();
                narrow_env(cond, true, &mut self.range_env);
                let tt_res = self.check_block(then_block, expected);
                self.range_env = saved_r.clone();
                let tt = tt_res?;
                let Some(eb) = else_branch else {
                    if tt != FlowType::Unit {
                        return Err(FlowError::new("TypeError", "T009", format!("'if' without 'else' must have Unit body, got {}", tt), Some(then_block.span.clone()))
                            .with_hint("Add an 'else { ... }' branch when returning a value."));
                    }
                    return Ok(FlowType::Unit);
                };
                narrow_env(cond, false, &mut self.range_env);
                let et_res = match eb {
                    ElseBranch::Block(b) => self.check_block(b, Some(&tt)),
                    ElseBranch::If(e) => self.check_expr(e, Some(&tt)),
                };
                self.range_env = saved_r;
                let et = et_res?;
                if tt != et {
                    return Err(FlowError::new("TypeError", "T002", format!("'if' and 'else' branches must have the same type: {} vs {}", tt, et), Some(span.clone())));
                }
                Ok(tt)
            }
            Expr::Lambda { params, ret_type, body, span } => self.check_lambda(params, ret_type.as_ref(), body, expected, span),
            Expr::Index { target, index, span: _ } => {
                let tt = self.check_expr(target, None)?;
                let FlowType::List(el) = tt else {
                    return Err(FlowError::new("TypeError", "T002", format!("Cannot index into non-list type {}", tt), Some(target.span().clone())));
                };
                let it = self.check_expr(index, Some(&FlowType::Int))?;
                if it != FlowType::Int {
                    return Err(FlowError::new("TypeError", "T002", format!("List index must be Int, got {}", it), Some(index.span().clone())));
                }
                Ok(*el)
            }
            Expr::Call { callee, args, span } => {
                let refs: Vec<&Expr> = args.iter().collect();
                self.check_call(callee, &refs, span, expected)
            }
            Expr::Pipe { left, target, span } => match target.as_ref() {
                Expr::Call { callee, args, .. } => {
                    let mut all: Vec<&Expr> = Vec::with_capacity(args.len() + 1);
                    all.push(left.as_ref());
                    for a in args {
                        all.push(a);
                    }
                    self.check_call(callee, &all, span, expected)
                }
                other => self.check_call(other, &[left.as_ref()], span, expected),
            },
            Expr::For { var, iter, body, span } => {
                let it = self.check_expr(iter, None)?;
                let FlowType::List(el_ty) = it else {
                    return Err(FlowError::new(
                        "TypeError",
                        "T002",
                        format!("'for' loop requires a List<T> iterable, got {}", it),
                        Some(iter.span().clone()),
                    ));
                };
                let mut mutated = HashSet::new();
                collect_assigned_vars_block(body, &mut mutated);
                self.widen_mutated(&mutated);
                self.loop_stack.push(LoopCtx { value_expected: None, allows_value_break: false });
                self.env.push();
                self.env.define(var, *el_ty);
                let body_res = self.check_block(body, None);
                self.env.pop();
                self.loop_stack.pop();
                self.widen_mutated(&mutated);
                let _ = span;
                body_res?;
                Ok(FlowType::Unit)
            }
            Expr::Loop { max_iters, body, else_branch, span } => {
                let mt = self.check_expr(max_iters, Some(&FlowType::Int))?;
                if mt != FlowType::Int {
                    return Err(FlowError::new(
                        "TypeError",
                        "T002",
                        format!("'loop max' bound must be Int, got {}", mt),
                        Some(max_iters.span().clone()),
                    ));
                }
                if let StaticVal::Int(n) = try_eval_static(max_iters, &self.static_env) {
                    if n < 0 {
                        return Err(FlowError::new(
                            "ContractViolation",
                            "C001",
                            format!("'loop max' bound must be >= 0, got {}", n),
                            Some(max_iters.span().clone()),
                        ));
                    }
                }
                let mut mutated = HashSet::new();
                collect_assigned_vars_block(body, &mut mutated);
                if let Some(eb) = else_branch {
                    collect_assigned_vars_block(eb, &mut mutated);
                }
                self.widen_mutated(&mutated);
                if let Some(eb) = else_branch {
                    let else_ty = self.check_block(eb, expected)?;
                    self.widen_mutated(&mutated);
                    self.loop_stack.push(LoopCtx {
                        value_expected: Some(else_ty.clone()),
                        allows_value_break: true,
                    });
                    let body_res = self.check_block(body, None);
                    self.loop_stack.pop();
                    self.widen_mutated(&mutated);
                    body_res?;
                    Ok(else_ty)
                } else {
                    self.loop_stack.push(LoopCtx {
                        value_expected: None,
                        allows_value_break: false,
                    });
                    let body_res = self.check_block(body, None);
                    self.loop_stack.pop();
                    self.widen_mutated(&mutated);
                    body_res?;
                    let _ = span;
                    Ok(FlowType::Unit)
                }
            }
            Expr::Break { value, span } => {
                let Some(ctx) = self.loop_stack.last().cloned() else {
                    return Err(FlowError::new(
                        "TypeError",
                        "T022",
                        "'break' can only be used inside a 'for' or 'loop max' body",
                        Some(span.clone()),
                    ));
                };
                match (value, ctx.allows_value_break) {
                    (Some(v), false) => {
                        let vt = self.check_expr(v, None)?;
                        if vt != FlowType::Unit {
                            return Err(FlowError::new(
                                "TypeError",
                                "T022",
                                "Cannot break with a value from a 'for' loop or a 'loop' without an 'else' branch",
                                Some(span.clone()),
                            )
                            .with_hint("Add an 'else { ... }' branch to 'loop max N' for when iterations are exhausted."));
                        }
                    }
                    (Some(v), true) => {
                        let exp = ctx.value_expected.as_ref().unwrap();
                        let vt = self.check_expr(v, Some(exp))?;
                        if &vt != exp {
                            return Err(FlowError::new(
                                "TypeError",
                                "T022",
                                format!("'break' value type mismatch: expected {} (matching 'else'), got {}", exp, vt),
                                Some(v.span().clone()),
                            ));
                        }
                    }
                    (None, true) => {
                        let exp = ctx.value_expected.as_ref().unwrap();
                        if *exp != FlowType::Unit {
                            return Err(FlowError::new(
                                "TypeError",
                                "T022",
                                format!("Loop with 'else' returning {} requires 'break <value>'", exp),
                                Some(span.clone()),
                            ));
                        }
                    }
                    (None, false) => {}
                }
                Ok(FlowType::Unit)
            }
            Expr::Continue { span } => {
                if self.loop_stack.is_empty() {
                    return Err(FlowError::new(
                        "TypeError",
                        "T022",
                        "'continue' can only be used inside a 'for' or 'loop max' body",
                        Some(span.clone()),
                    ));
                }
                Ok(FlowType::Unit)
            }
            Expr::DryRun { body, span } => {
                if self.in_memo_fn {
                    return Err(FlowError::new(
                        "TypeError",
                        "T023",
                        "dry_run block cannot be used inside a memo fn",
                        Some(span.clone()),
                    ));
                }
                let body_ty = self.check_block(body, None)?;
                Ok(FlowType::RecordInst {
                    name: "DryRunResult".to_string(),
                    type_args: vec![body_ty],
                })
            }
            Expr::Sandbox { options, body, span } => {
                const ALLOWED: &[&str] = &[
                    "max_steps",
                    "max_mem_mb",
                    "allow_read",
                    "allow_write",
                    "allow_net",
                    "allow_env",
                    "allow_ffi",
                    "allow_db",
                    "allow_wasm",
                ];
                let mut seen = HashSet::new();
                for (k, v) in options {
                    if !ALLOWED.contains(&k.as_str()) {
                        return Err(FlowError::new(
                            "TypeError",
                            "T026",
                            format!("Unknown sandbox option {:?}", k),
                            Some(v.span().clone()),
                        )
                        .with_hint("Allowed options: max_steps, max_mem_mb, allow_read, allow_write, allow_net, allow_env, allow_ffi, allow_db, allow_wasm."));
                    }
                    if !seen.insert(k.clone()) {
                        return Err(FlowError::new(
                            "TypeError",
                            "T026",
                            format!("Duplicate sandbox option {:?}", k),
                            Some(v.span().clone()),
                        ));
                    }
                    if k == "max_steps" || k == "max_mem_mb" {
                        let vt = self.check_expr(v, Some(&FlowType::Int))?;
                        if vt != FlowType::Int {
                            return Err(FlowError::new(
                                "TypeError",
                                "T002",
                                format!("sandbox '{}' must be Int, got {}", k, vt),
                                Some(v.span().clone()),
                            ));
                        }
                    } else {
                        let Expr::List { elements, .. } = v else {
                            return Err(FlowError::new(
                                "TypeError",
                                "T026",
                                format!("sandbox '{}' must be a literal list of strings", k),
                                Some(v.span().clone()),
                            ));
                        };
                        for el in elements {
                            if !matches!(el, Expr::Str { .. }) {
                                return Err(FlowError::new(
                                    "TypeError",
                                    "T026",
                                    format!("sandbox '{}' entries must be string literals", k),
                                    Some(el.span().clone()),
                                ));
                            }
                        }
                    }
                }
                let _ = span;
                self.check_block(body, expected)
            }
            Expr::RecordLit { type_name, base, fields, span } => self.check_record_lit(type_name, base.as_deref(), fields, expected, span),
            Expr::Field { target, field, span } => {
                let tt = self.check_expr(target, None)?;
                match tt {
                    FlowType::Record(rname) => self
                        .record_fields
                        .get(&rname)
                        .and_then(|m| m.get(field))
                        .cloned()
                        .ok_or_else(|| FlowError::new("TypeError", "T015", format!("Type {:?} has no field {:?}", rname, field), Some(span.clone()))),
                    FlowType::RecordInst { name: rname, type_args } => {
                        let raw = self
                            .record_fields
                            .get(&rname)
                            .and_then(|m| m.get(field))
                            .cloned()
                            .ok_or_else(|| FlowError::new("TypeError", "T015", format!("Type {:?} has no field {:?}", rname, field), Some(span.clone())))?;
                        let mapping: HashMap<String, FlowType> = self
                            .record_type_params
                            .get(&rname)
                            .map(|tps| tps.iter().cloned().zip(type_args.iter().cloned()).collect())
                            .unwrap_or_default();
                        Ok(raw.substitute(&mapping))
                    }
                    other => Err(FlowError::new("TypeError", "T002", format!("Cannot access field '.{}' on non-record type {}", field, other), Some(span.clone()))),
                }
            }
            Expr::Try { expr: inner, span } => {
                let Some(FlowType::Enum { name: rname, type_args: rargs }) = &self.current_fn_ret else {
                    return Err(FlowError::new("TypeError", "T013", "Operator '?' can only be used inside a function returning Result<T, E>", Some(span.clone())));
                };
                if rname != "Result" {
                    return Err(FlowError::new("TypeError", "T013", "Operator '?' can only be used inside a function returning Result<T, E>", Some(span.clone())));
                }
                let expected_err = rargs[1].clone();
                let it = self.check_expr(inner, None)?;
                let FlowType::Enum { name: iname, type_args: iargs } = it else {
                    return Err(FlowError::new("TypeError", "T013", format!("Operator '?' requires a Result<T, E> value, got {}", it), Some(inner.span().clone())));
                };
                if iname != "Result" {
                    return Err(FlowError::new("TypeError", "T013", format!("Operator '?' requires a Result<T, E> value, got {}", FlowType::Enum { name: iname, type_args: iargs }), Some(inner.span().clone())));
                }
                if iargs[1] != expected_err {
                    return Err(FlowError::new("TypeError", "T002", format!("Error type mismatch in '?': got {}, enclosing function expects {}", iargs[1], expected_err), Some(span.clone())));
                }
                Ok(iargs[0].clone())
            }
            Expr::Match { subject, arms, span } => self.check_match(subject, arms, expected, span),
        }
    }

    fn check_binary(&mut self, op: &str, left: &Expr, right: &Expr, span: &SourceSpan) -> Result<FlowType, FlowError> {
        let lt = self.check_expr(left, None)?;
        let rt = self.check_expr(right, None)?;
        match op {
            "&&" | "||" => {
                if lt != FlowType::Bool || rt != FlowType::Bool {
                    return Err(FlowError::new("TypeError", "T002", format!("Operator '{}' requires Bool operands, got {} and {}", op, lt, rt), Some(span.clone())));
                }
                Ok(FlowType::Bool)
            }
            "==" | "!=" => {
                if lt != rt {
                    return Err(FlowError::new("TypeError", "T002", format!("Cannot compare different types {} and {} with '{}'", lt, rt, op), Some(span.clone())));
                }
                Ok(FlowType::Bool)
            }
            "<" | "<=" | ">" | ">=" => {
                if lt != rt || !matches!(lt, FlowType::Int | FlowType::Float) {
                    return Err(FlowError::new("TypeError", "T002", format!("Operator '{}' requires matching Int or Float operands, got {} and {}", op, lt, rt), Some(span.clone())));
                }
                Ok(FlowType::Bool)
            }
            "+" => {
                if lt == rt && matches!(lt, FlowType::Int | FlowType::Float | FlowType::Str) {
                    Ok(lt)
                } else {
                    Err(FlowError::new("TypeError", "T002", format!("Operator '+' cannot be applied to {} and {}", lt, rt), Some(span.clone()))
                        .with_hint("Flow has no implicit conversions; use matching types."))
                }
            }
            "-" | "*" | "/" => {
                if lt == rt && matches!(lt, FlowType::Int | FlowType::Float) {
                    Ok(lt)
                } else {
                    Err(FlowError::new("TypeError", "T002", format!("Operator '{}' requires matching Int or Float operands, got {} and {}", op, lt, rt), Some(span.clone()))
                        .with_hint("Flow has no implicit Int/Float conversion; use Float literals like '2.0'."))
                }
            }
            "%" => {
                if lt == FlowType::Int && rt == FlowType::Int {
                    Ok(FlowType::Int)
                } else {
                    Err(FlowError::new("TypeError", "T002", format!("Operator '%' requires Int operands, got {} and {}", lt, rt), Some(span.clone())))
                }
            }
            _ => Err(FlowError::new("TypeError", "T999", format!("Unknown binary operator {:?}", op), Some(span.clone()))),
        }
    }

    fn check_lambda(
        &mut self,
        params: &[LambdaParam],
        ret_type: Option<&TypeNode>,
        body: &ArmBody,
        expected: Option<&FlowType>,
        span: &SourceSpan,
    ) -> Result<FlowType, FlowError> {
        let exp_fn = match expected {
            Some(FlowType::Fn { params: ep, ret: er }) => Some((ep, er.as_ref())),
            _ => None,
        };
        if let Some((ep, _)) = exp_fn {
            if ep.len() != params.len() {
                return Err(FlowError::new("TypeError", "T003", format!("Lambda expects {} parameter(s), got {}", ep.len(), params.len()), Some(span.clone())));
            }
        }
        self.env.push();
        let mut ptypes = Vec::new();
        for (idx, p) in params.iter().enumerate() {
            let pty = if let Some(ann) = &p.type_ann {
                let t = self.resolve_type(ann, &self.current_type_params)?;
                if let Some((ep, _)) = exp_fn {
                    if t != ep[idx] {
                        self.env.pop();
                        return Err(FlowError::new("TypeError", "T002", format!("Lambda parameter '{}' annotated as {}, expected {}", p.name, t, ep[idx]), Some(p.span.clone())));
                    }
                }
                t
            } else if let Some((ep, _)) = exp_fn {
                if !ep[idx].has_unresolved_var() {
                    ep[idx].clone()
                } else {
                    self.env.pop();
                    return Err(FlowError::new("TypeError", "T010", format!("Cannot infer type of lambda parameter '{}'", p.name), Some(p.span.clone()))
                        .with_hint(format!("Add a type annotation, e.g. '|{}: Int| => ...'.", p.name)));
                }
            } else {
                self.env.pop();
                return Err(FlowError::new("TypeError", "T010", format!("Cannot infer type of lambda parameter '{}'", p.name), Some(p.span.clone()))
                    .with_hint(format!("Add a type annotation, e.g. '|{}: Int| => ...'.", p.name)));
            };
            self.env.define(&p.name, pty.clone());
            ptypes.push(pty);
        }
        let exp_ret = if let Some(rn) = ret_type {
            Some(self.resolve_type(rn, &self.current_type_params)?)
        } else {
            exp_fn.and_then(|(_, er)| if er.has_unresolved_var() { None } else { Some(er.clone()) })
        };
        let saved_fn_ret = self.current_fn_ret.take();
        let saved_loops = std::mem::take(&mut self.loop_stack);
        self.lambda_boundaries.push(self.env.scopes.len() - 1);
        self.current_fn_ret = exp_ret.clone();
        let body_res = match body {
            ArmBody::Block(b) => self.check_block(b, exp_ret.as_ref()),
            ArmBody::Expr(e) => self.check_expr(e, exp_ret.as_ref()),
        };
        self.lambda_boundaries.pop();
        self.loop_stack = saved_loops;
        self.current_fn_ret = saved_fn_ret;
        self.env.pop();
        let body_ty = body_res?;
        if let Some(rn) = ret_type {
            let declared = self.resolve_type(rn, &self.current_type_params)?;
            if body_ty != declared {
                return Err(FlowError::new("TypeError", "T002", format!("Lambda body returns {}, declared {}", body_ty, declared), Some(body.span().clone())));
            }
            return Ok(FlowType::Fn { params: ptypes, ret: Box::new(declared) });
        }
        Ok(FlowType::Fn { params: ptypes, ret: Box::new(body_ty) })
    }

    fn check_nullary_variant(&self, name: &str, expected: Option<&FlowType>, span: &SourceSpan) -> Result<FlowType, FlowError> {
        let vi = &self.variant_infos[name];
        let edef = &self.enum_defs[&vi.enum_name];
        if let Some(pt) = &vi.payload_type {
            return Err(FlowError::new("TypeError", "T003", format!("Variant '{}' requires a payload argument of type {}", name, pt), Some(span.clone())));
        }
        if edef.type_params.is_empty() {
            return Ok(FlowType::Enum { name: edef.name.clone(), type_args: Vec::new() });
        }
        if let Some(exp @ FlowType::Enum { name: ename, .. }) = expected {
            if ename == &edef.name && !exp.has_unresolved_var() {
                return Ok(exp.clone());
            }
        }
        Err(FlowError::new("TypeError", "T012", format!("Cannot infer type arguments for variant '{}' of enum {}", name, edef.name), Some(span.clone()))
            .with_hint(format!("Provide a type annotation or return type for {}<...>.", edef.name)))
    }

    fn check_variant_call(&mut self, name: &str, args: &[&Expr], span: &SourceSpan, expected: Option<&FlowType>) -> Result<FlowType, FlowError> {
        let vi = self.variant_infos[name].clone();
        let edef = self.enum_defs[&vi.enum_name].clone();
        let Some(payload_pat) = vi.payload_type else {
            return Err(FlowError::new("TypeError", "T003", format!("Nullary variant '{}' takes no arguments", name), Some(span.clone())));
        };
        if args.len() != 1 {
            return Err(FlowError::new("TypeError", "T003", format!("Variant '{}' expects 1 argument, got {}", name, args.len()), Some(span.clone())));
        }
        let mut mapping = HashMap::new();
        if let Some(FlowType::Enum { name: ename, type_args }) = expected {
            if ename == &edef.name {
                for (tp, ta) in edef.type_params.iter().zip(type_args.iter()) {
                    if !ta.has_unresolved_var() {
                        mapping.insert(tp.clone(), ta.clone());
                    }
                }
            }
        }
        let p_exp = payload_pat.substitute(&mapping);
        let arg_ty = self.check_expr(args[0], Some(&p_exp))?;
        match_type_vars(&payload_pat, &arg_ty, &mut mapping, args[0].span())?;
        let mut resolved = Vec::new();
        for tp in &edef.type_params {
            let Some(t) = mapping.get(tp) else {
                return Err(FlowError::new("TypeError", "T012", format!("Cannot infer full {}<{}> type for '{}(...)'", edef.name, edef.type_params.join(", "), name), Some(span.clone()))
                    .with_hint(format!("Provide a {}<...> type annotation or return type.", edef.name)));
            };
            resolved.push(t.clone());
        }
        Ok(FlowType::Enum { name: edef.name, type_args: resolved })
    }

    fn check_call(&mut self, callee: &Expr, args: &[&Expr], span: &SourceSpan, expected: Option<&FlowType>) -> Result<FlowType, FlowError> {
        if let Expr::Ident { name, .. } = callee {
            if self.env.lookup(name).is_none() {
                if self.variant_infos.contains_key(name) {
                    return self.check_variant_call(name, args, span, expected);
                }
                if self.enabled_builtins.contains(name) {
                    return self.check_builtin_call(name, args, span, expected);
                }
                if let Some(mod_name) = std_module_for_builtin(name) {
                    return Err(FlowError::new("TypeError", "T007", format!("Builtin '{}' requires importing {:?}", name, mod_name), Some(callee.span().clone()))
                        .with_hint(format!("Add `import \"{}\"` at the top of your file.", mod_name)));
                }
            }
        }
        if let Expr::Lambda { params, ret_type, body, span: lspan } = callee {
            if params.len() != args.len() {
                return Err(FlowError::new("TypeError", "T003", format!("Expected {} argument(s), got {}", params.len(), args.len()), Some(span.clone())));
            }
            let mut arg_types = Vec::new();
            for a in args {
                arg_types.push(self.check_expr(a, None)?);
            }
            let exp_ret = expected.cloned().unwrap_or_else(|| FlowType::Var("_lam_ret".to_string()));
            let exp_fn = FlowType::Fn { params: arg_types, ret: Box::new(exp_ret) };
            let lam_ty = self.check_lambda(params, ret_type.as_ref(), body, Some(&exp_fn), lspan)?;
            if let FlowType::Fn { ret, .. } = lam_ty {
                return Ok(*ret);
            }
        }
        if let Expr::Ident { name, .. } = callee {
            if let Some(tparams) = self.fn_type_params.get(name).cloned() {
                if !tparams.is_empty() {
                    let (ptypes, ret) = self.fn_sigs[name].clone();
                    if ptypes.len() != args.len() {
                        return Err(FlowError::new("TypeError", "T003", format!("Expected {} argument(s), got {}", ptypes.len(), args.len()), Some(span.clone())));
                    }
                    let mut mapping = HashMap::new();
                    if let Some(exp) = expected {
                        if !exp.has_unresolved_var() {
                            let _ = match_type_vars(&ret, exp, &mut mapping, span);
                        }
                    }
                    for (a, pat) in args.iter().zip(ptypes.iter()) {
                        let exp_arg = pat.substitute(&mapping);
                        let at = self.check_expr(a, Some(&exp_arg))?;
                        match_type_vars(pat, &at, &mut mapping, a.span())?;
                    }
                    for tp in &tparams {
                        if !mapping.contains_key(tp) {
                            return Err(FlowError::new(
                                "TypeError",
                                "T012",
                                format!("Cannot infer type parameter '{}' for generic function '{}'", tp, name),
                                Some(span.clone()),
                            ));
                        }
                    }
                    if let Some(fdecl) = self.fn_decls.get(name) {
                        verify_static_call_contracts(fdecl, args, &self.static_env, &self.range_env, span)?;
                    }
                    return Ok(ret.substitute(&mapping));
                }
            }
        }
        let callee_ty = self.check_expr(callee, None)?;
        let FlowType::Fn { params: ptypes, ret } = callee_ty else {
            return Err(FlowError::new("TypeError", "T011", format!("Cannot call non-function value of type {}", callee_ty), Some(callee.span().clone())));
        };
        if ptypes.len() != args.len() {
            return Err(FlowError::new("TypeError", "T003", format!("Expected {} argument(s), got {}", ptypes.len(), args.len()), Some(span.clone())));
        }
        for (a, exp_pt) in args.iter().zip(ptypes.iter()) {
            let at = self.check_expr(a, Some(exp_pt))?;
            if &at != exp_pt {
                return Err(FlowError::new("TypeError", "T002", format!("Argument type mismatch: expected {}, got {}", exp_pt, at), Some(a.span().clone())));
            }
        }
        if let Expr::Ident { name, .. } = callee {
            if let Some(fdecl) = self.fn_decls.get(name) {
                verify_static_call_contracts(fdecl, args, &self.static_env, &self.range_env, span)?;
            }
        }
        Ok(*ret)
    }

    fn check_builtin_call(&mut self, name: &str, args: &[&Expr], span: &SourceSpan, expected: Option<&FlowType>) -> Result<FlowType, FlowError> {
        let sig = builtin_sig(name).unwrap();
        if sig.params.len() != args.len() {
            return Err(FlowError::new("TypeError", "T003", format!("Builtin '{}' expects {} argument(s), got {}", name, sig.params.len(), args.len()), Some(span.clone())));
        }
        let mut mapping = HashMap::new();
        if let Some(exp) = expected {
            if !exp.has_unresolved_var() && matches!((&sig.ret, exp), (FlowType::Map(_), FlowType::Map(_)) | (FlowType::List(_), FlowType::List(_))) {
                let _ = match_type_vars(&sig.ret, exp, &mut mapping, span);
            }
        }
        for (arg, pat) in args.iter().zip(sig.params.iter()) {
            let exp_arg = pat.substitute(&mapping);
            let at = self.check_expr(arg, Some(&exp_arg))?;
            match_type_vars(pat, &at, &mut mapping, arg.span())?;
        }
        let _ = is_core_builtin;
        if name == "trust" {
            let reason = match args[1] {
                Expr::Str { value, .. } if !value.trim().is_empty() => value.clone(),
                _ => {
                    return Err(FlowError::new(
                        "TypeError",
                        "T025",
                        "trust(value, reason) requires a non-empty string literal reason for Trust Receipt auditing",
                        Some(args[1].span().clone()),
                    ));
                }
            };
            self.trust_overrides.push(TrustOverride {
                file: span.file.clone(),
                line: span.line,
                col: span.col,
                reason,
            });
        }
        if self.taint_mode != "off" {
            let sink_arg: Option<(usize, &str)> = match name {
                "db_exec" | "db_query" => Some((1, "raw SQL query (use db_exec_params/db_query_params or validate via ensure)")),
                "write_file" | "remove_file" | "mkdir_all" => Some((0, "filesystem path")),
                "http_get" | "http_post" | "http_post_json" | "http_get_headers" => Some((0, "HTTP URL")),
                "http_request" | "http_fetch" | "http_fetch_retry" | "http_batch" => Some((1, "HTTP URL")),
                _ => None,
            };
            if let Some((idx, desc)) = sink_arg {
                if let Some(arg) = args.get(idx) {
                    if self.expr_is_tainted(arg) {
                        let msg = format!(
                            "Untrusted value passed to '{}' {} — validate via a function with an 'ensure' contract or wrap with trust(val, \"reason\")",
                            name, desc
                        );
                        if self.taint_mode == "warn" {
                            self.taint_warnings.push(format!("{}:{}: {}", arg.span().file, arg.span().line, msg));
                        } else {
                            return Err(FlowError::new("TypeError", "T025", msg, Some(arg.span().clone())));
                        }
                    }
                }
            }
        }
        let out = sig.ret.substitute(&mapping);
        if out.has_unresolved_var() {
            return Err(FlowError::new(
                "TypeError",
                "T012",
                format!("Cannot infer type argument(s) for '{}'; add a type annotation", name),
                Some(span.clone()),
            ));
        }
        Ok(out)
    }

    fn check_record_lit(
        &mut self,
        type_name: &str,
        base: Option<&Expr>,
        fields: &[RecordFieldInit],
        expected: Option<&FlowType>,
        span: &SourceSpan,
    ) -> Result<FlowType, FlowError> {
        if !self.record_types.contains(type_name) {
            return Err(FlowError::new("TypeError", "T001", format!("Unknown record type {:?}", type_name), Some(span.clone())));
        }
        let fmap = self.record_fields[type_name].clone();
        let tparams = self.record_type_params.get(type_name).cloned().unwrap_or_default();
        let mut base_type_args: Option<Vec<FlowType>> = None;
        if let Some(bexpr) = base {
            let bty = self.check_expr(bexpr, expected)?;
            match bty {
                FlowType::Record(ref rn) if rn == type_name && tparams.is_empty() => {}
                FlowType::RecordInst { ref name, ref type_args } if name == type_name => {
                    base_type_args = Some(type_args.clone());
                }
                other => {
                    return Err(FlowError::new(
                        "TypeError",
                        "T002",
                        format!("Record update '..base' for '{}' expects type {}, got {}", type_name, type_name, other),
                        Some(bexpr.span().clone()),
                    ));
                }
            }
        }

        let result_ty = if tparams.is_empty() {
            let mut seen = HashSet::new();
            for f in fields {
                if !seen.insert(f.name.clone()) {
                    return Err(FlowError::new("TypeError", "T004", format!("Duplicate field {:?} in '{}' literal", f.name, type_name), Some(f.span.clone())));
                }
                let Some(expected_ty) = fmap.get(&f.name) else {
                    return Err(FlowError::new("TypeError", "T015", format!("Type {:?} has no field {:?}", type_name, f.name), Some(f.span.clone())));
                };
                let vt = self.check_expr(&f.value, Some(expected_ty))?;
                if &vt != expected_ty {
                    return Err(FlowError::new("TypeError", "T002", format!("Field '{}' expects {}, got {}", f.name, expected_ty, vt), Some(f.value.span().clone())));
                }
            }
            if base.is_none() {
                let missing: Vec<&String> = fmap.keys().filter(|k| !seen.contains(*k)).collect();
                if !missing.is_empty() {
                    let names: Vec<&str> = missing.iter().map(|s| s.as_str()).collect();
                    return Err(FlowError::new("TypeError", "T016", format!("Missing field(s) {} in '{}' literal", names.join(", "), type_name), Some(span.clone())));
                }
            }
            FlowType::Record(type_name.to_string())
        } else {
            let mut mapping = HashMap::new();
            if let Some(ref bargs) = base_type_args {
                for (tp, ta) in tparams.iter().zip(bargs.iter()) {
                    mapping.insert(tp.clone(), ta.clone());
                }
            } else if let Some(FlowType::RecordInst { name: ename, type_args }) = expected {
                if ename == type_name {
                    for (tp, ta) in tparams.iter().zip(type_args.iter()) {
                        if !ta.has_unresolved_var() {
                            mapping.insert(tp.clone(), ta.clone());
                        }
                    }
                }
            }
            let mut seen = HashSet::new();
            for f in fields {
                if !seen.insert(f.name.clone()) {
                    return Err(FlowError::new("TypeError", "T004", format!("Duplicate field {:?} in '{}' literal", f.name, type_name), Some(f.span.clone())));
                }
                let Some(field_pat) = fmap.get(&f.name) else {
                    return Err(FlowError::new("TypeError", "T015", format!("Type {:?} has no field {:?}", type_name, f.name), Some(f.span.clone())));
                };
                let exp_ft = field_pat.substitute(&mapping);
                let vt = self.check_expr(&f.value, Some(&exp_ft))?;
                match_type_vars(field_pat, &vt, &mut mapping, f.value.span())?;
            }
            if base.is_none() {
                let missing: Vec<&String> = fmap.keys().filter(|k| !seen.contains(*k)).collect();
                if !missing.is_empty() {
                    let names: Vec<&str> = missing.iter().map(|s| s.as_str()).collect();
                    return Err(FlowError::new("TypeError", "T016", format!("Missing field(s) {} in '{}' literal", names.join(", "), type_name), Some(span.clone())));
                }
            }
            let mut resolved = Vec::with_capacity(tparams.len());
            for tp in &tparams {
                let Some(t) = mapping.get(tp) else {
                    return Err(FlowError::new(
                        "TypeError",
                        "T012",
                        format!("Cannot infer type parameter '{}' for record '{}<{}>'", tp, type_name, tparams.join(", ")),
                        Some(span.clone()),
                    )
                    .with_hint(format!("Add a {}<...> type annotation.", type_name)));
                };
                resolved.push(t.clone());
            }
            FlowType::RecordInst { name: type_name.to_string(), type_args: resolved }
        };

        if let Some(invs) = self.record_invariants.get(type_name) {
            let mut fexprs: HashMap<String, &Expr> = HashMap::new();
            for f in fields {
                fexprs.insert(f.name.clone(), &f.value);
            }
            let proven = verify_record_invariants_static(
                type_name,
                invs,
                &fexprs,
                &self.static_env,
                &self.range_env,
                span,
            )?;
            self.proven_record_invariants
                .insert((span.file.clone(), span.line, span.col), proven);
        }
        Ok(result_ty)
    }

    fn expr_is_tainted(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Ident { name, .. } => self.taint_env.get(name).copied().unwrap_or(false),
            Expr::Binary { left, right, .. } => self.expr_is_tainted(left) || self.expr_is_tainted(right),
            Expr::Unary { operand, .. } | Expr::Try { expr: operand, .. } | Expr::Field { target: operand, .. } => {
                self.expr_is_tainted(operand)
            }
            Expr::Index { target, index, .. } => self.expr_is_tainted(target) || self.expr_is_tainted(index),
            Expr::List { elements, .. } => elements.iter().any(|e| self.expr_is_tainted(e)),
            Expr::RecordLit { base, fields, .. } => {
                base.as_ref().map_or(false, |b| self.expr_is_tainted(b))
                    || fields.iter().any(|f| self.expr_is_tainted(&f.value))
            }
            Expr::Call { callee, args, .. } => {
                if let Expr::Ident { name, .. } = callee.as_ref() {
                    if name == "trust" {
                        return false;
                    }
                    if self.sanitized_fns.contains(name) {
                        return false;
                    }
                    if self.extern_specs.contains_key(name)
                        || matches!(
                            name.as_str(),
                            "http_get"
                                | "http_post"
                                | "http_request"
                                | "http_get_headers"
                                | "http_post_json"
                                | "http_fetch" | "http_fetch_retry" | "http_batch"
                                | "read_file"
                                | "env_get"
                        )
                    {
                        return true;
                    }
                }
                args.iter().any(|a| self.expr_is_tainted(a))
            }
            Expr::Pipe { left, target, .. } => match target.as_ref() {
                Expr::Call { callee, args, .. } => {
                    if let Expr::Ident { name, .. } = callee.as_ref() {
                        if name == "trust" || self.sanitized_fns.contains(name) {
                            return false;
                        }
                        if self.extern_specs.contains_key(name)
                            || matches!(
                                name.as_str(),
                                "http_get"
                                    | "http_post"
                                    | "http_request"
                                    | "http_get_headers"
                                    | "http_post_json"
                                    | "http_fetch" | "http_fetch_retry" | "http_batch"
                                    | "read_file"
                                    | "env_get"
                            )
                        {
                            return true;
                        }
                    }
                    self.expr_is_tainted(left) || args.iter().any(|a| self.expr_is_tainted(a))
                }
                Expr::Ident { name, .. } => {
                    if name == "trust" || self.sanitized_fns.contains(name) {
                        return false;
                    }
                    if self.extern_specs.contains_key(name)
                        || matches!(
                            name.as_str(),
                            "http_get"
                                | "http_post"
                                | "http_request"
                                | "http_get_headers"
                                | "http_post_json"
                                | "http_fetch" | "http_fetch_retry" | "http_batch"
                                | "read_file"
                                | "env_get"
                        )
                    {
                        return true;
                    }
                    self.expr_is_tainted(left)
                }
                other => self.expr_is_tainted(left) || self.expr_is_tainted(other),
            },
            Expr::If { then_block, else_branch, .. } => {
                let then_t = then_block.items.last().map_or(false, |it| match it {
                    BlockItem::Expr(e) => self.expr_is_tainted(e),
                    _ => false,
                });
                let else_t = match else_branch {
                    Some(ElseBranch::Block(b)) => b.items.last().map_or(false, |it| match it {
                        BlockItem::Expr(e) => self.expr_is_tainted(e),
                        _ => false,
                    }),
                    Some(ElseBranch::If(e)) => self.expr_is_tainted(e),
                    None => false,
                };
                then_t || else_t
            }
            Expr::Block(b) => b.items.last().map_or(false, |it| match it {
                BlockItem::Expr(e) => self.expr_is_tainted(e),
                _ => false,
            }),
            Expr::Match { subject, arms, .. } => {
                self.expr_is_tainted(subject)
                    || arms.iter().any(|a| match &a.body {
                        ArmBody::Block(b) => b.items.last().map_or(false, |it| match it {
                            BlockItem::Expr(e) => self.expr_is_tainted(e),
                            _ => false,
                        }),
                        ArmBody::Expr(e) => self.expr_is_tainted(e),
                    })
            }
            Expr::Sandbox { body, .. } | Expr::DryRun { body, .. } => body.items.last().map_or(false, |it| match it {
                BlockItem::Expr(e) => self.expr_is_tainted(e),
                _ => false,
            }),
            _ => false,
        }
    }

    fn is_unconditional_pat(&self, pat: &Pattern, subj_ty: &FlowType) -> bool {
        match pat {
            Pattern::Wildcard { .. } => true,
            Pattern::Ident { name, .. } => {
                if let FlowType::Enum { name: ename, .. } = subj_ty {
                    if let Some(edef) = self.enum_defs.get(ename) {
                        if edef.variant_map.contains_key(name) {
                            return false;
                        }
                    }
                }
                true
            }
            _ => false,
        }
    }

    fn check_match(&mut self, subject: &Expr, arms: &[MatchArm], expected: Option<&FlowType>, span: &SourceSpan) -> Result<FlowType, FlowError> {
        let subj_ty = self.check_expr(subject, None)?;
        let subj_tainted = self.expr_is_tainted(subject);
        let mut arm_ty: Option<FlowType> = expected.filter(|t| !t.has_unresolved_var()).cloned();
        let mut has_catchall = false;
        let mut bool_cov = HashSet::new();
        let mut cov_variants = HashSet::new();
        let mut nested_variants: HashMap<String, HashSet<String>> = HashMap::new();
        let mut nested_bools: HashMap<String, HashSet<bool>> = HashMap::new();

        for arm in arms {
            self.env.push();
            let saved_taint = self.taint_env.clone();
            let (cv, is_catch) = self.check_pattern(&arm.pattern, &subj_ty)?;
            if subj_tainted {
                mark_pattern_tainted(&arm.pattern, &mut self.taint_env);
            }
            if is_catch {
                has_catchall = true;
            } else if let Some(v) = cv {
                cov_variants.insert(v);
            } else if let Pattern::Literal { value: LiteralValue::Bool(b), .. } = &arm.pattern {
                bool_cov.insert(*b);
            } else if let (Pattern::Variant { name: vname, inner: Some(inner_pat), .. }, FlowType::Enum { name: ename, type_args }) = (&arm.pattern, &subj_ty) {
                let edef = &self.enum_defs[ename];
                let vi = &edef.variant_map[vname];
                if let Some(pt) = &vi.payload_type {
                    let map: HashMap<String, FlowType> = edef.type_params.iter().cloned().zip(type_args.iter().cloned()).collect();
                    let inner_ty = pt.substitute(&map);
                    match (inner_pat.as_ref(), &inner_ty) {
                        (Pattern::Literal { value: LiteralValue::Bool(b), .. }, FlowType::Bool) => {
                            let set = nested_bools.entry(vname.clone()).or_default();
                            set.insert(*b);
                            if set.len() == 2 {
                                cov_variants.insert(vname.clone());
                            }
                        }
                        (ip, FlowType::Enum { name: iname, type_args: iargs }) => {
                            let iedef = &self.enum_defs[iname];
                            let mut ivn = None;
                            if let Pattern::Variant { name: ivname, inner: Some(ii), .. } = ip {
                                if let Some(ivi) = iedef.variant_map.get(ivname) {
                                    if let Some(ipt) = &ivi.payload_type {
                                        let imap: HashMap<String, FlowType> = iedef.type_params.iter().cloned().zip(iargs.iter().cloned()).collect();
                                        if self.is_unconditional_pat(ii, &ipt.substitute(&imap)) {
                                            ivn = Some(ivname.clone());
                                        }
                                    }
                                }
                            } else if let Pattern::Ident { name: ivname, .. } = ip {
                                if iedef.variant_map.contains_key(ivname) {
                                    ivn = Some(ivname.clone());
                                }
                            }
                            if let Some(name_ok) = ivn {
                                let set = nested_variants.entry(vname.clone()).or_default();
                                set.insert(name_ok);
                                if iedef.variants.iter().all(|v| set.contains(&v.name)) {
                                    cov_variants.insert(vname.clone());
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            let bt = match &arm.body {
                ArmBody::Block(b) => self.check_block(b, arm_ty.as_ref()),
                ArmBody::Expr(e) => self.check_expr(e, arm_ty.as_ref()),
            };
            self.env.pop();
            self.taint_env = saved_taint;
            let bt = bt?;
            if let Some(at) = &arm_ty {
                if &bt != at {
                    return Err(FlowError::new("TypeError", "T002", format!("Match arms must return the same type: expected {}, got {}", at, bt), Some(arm.body.span().clone())));
                }
            } else {
                arm_ty = Some(bt);
            }
        }

        if !has_catchall {
            if subj_ty == FlowType::Bool && bool_cov.len() == 2 {
                // ok
            } else if let FlowType::Enum { name: ename, .. } = &subj_ty {
                let edef = &self.enum_defs[ename];
                let missing: Vec<&str> = edef.variants.iter().filter(|v| !cov_variants.contains(&v.name)).map(|v| v.name.as_str()).collect();
                if !missing.is_empty() {
                    return Err(FlowError::new(
                        "TypeError",
                        "T014",
                        format!("Non-exhaustive match on type {}; missing variants: {}", subj_ty, missing.join(", ")),
                        Some(span.clone()),
                    )
                    .with_hint("Cover all variants or add a '_' wildcard arm."));
                }
            } else {
                return Err(FlowError::new("TypeError", "T014", format!("Non-exhaustive match on type {}", subj_ty), Some(span.clone()))
                    .with_hint("Cover all cases or add a '_' wildcard arm."));
            }
        }
        Ok(arm_ty.unwrap_or(FlowType::Unit))
    }

    fn check_pattern(&mut self, pat: &Pattern, subj_ty: &FlowType) -> Result<(Option<String>, bool), FlowError> {
        match pat {
            Pattern::Wildcard { .. } => Ok((None, true)),
            Pattern::Ident { name, span } => {
                if let FlowType::Enum { name: ename, .. } = subj_ty {
                    if let Some(vi) = self.enum_defs[ename].variant_map.get(name) {
                        if vi.payload_type.is_some() {
                            return Err(FlowError::new("TypeError", "T003", format!("Variant '{}' requires a payload pattern like '{}(x)'", name, name), Some(span.clone())));
                        }
                        return Ok((Some(vi.name.clone()), false));
                    }
                }
                self.env.define(name, subj_ty.clone());
                Ok((None, true))
            }
            Pattern::Literal { value, span } => {
                let lt = match value {
                    LiteralValue::Bool(_) => FlowType::Bool,
                    LiteralValue::Int(_) => FlowType::Int,
                    LiteralValue::Float(_) => FlowType::Float,
                    LiteralValue::Str(_) => FlowType::Str,
                };
                if &lt != subj_ty {
                    return Err(FlowError::new("TypeError", "T002", format!("Pattern of type {} cannot match subject of type {}", lt, subj_ty), Some(span.clone())));
                }
                Ok((None, false))
            }
            Pattern::Variant { name, inner, span } => {
                let FlowType::Enum { name: ename, type_args } = subj_ty else {
                    return Err(FlowError::new("TypeError", "T002", format!("Variant pattern '{}(...)' requires an enum type, got {}", name, subj_ty), Some(span.clone())));
                };
                let edef = self.enum_defs[ename].clone();
                let Some(vi) = edef.variant_map.get(name) else {
                    return Err(FlowError::new("TypeError", "T018", format!("Enum '{}' has no variant '{}'", ename, name), Some(span.clone())));
                };
                let Some(pt) = &vi.payload_type else {
                    return Err(FlowError::new("TypeError", "T003", format!("Nullary variant '{}' cannot have a payload pattern", name), Some(span.clone())));
                };
                let map: HashMap<String, FlowType> = edef.type_params.iter().cloned().zip(type_args.iter().cloned()).collect();
                let inner_ty = pt.substitute(&map);
                let inner_pat = inner.as_ref().unwrap();
                self.check_pattern(inner_pat, &inner_ty)?;
                let cov = if self.is_unconditional_pat(inner_pat, &inner_ty) {
                    Some(vi.name.clone())
                } else {
                    None
                };
                Ok((cov, false))
            }
        }
    }
}

fn mark_pattern_tainted(pat: &Pattern, taint: &mut HashMap<String, bool>) {
    match pat {
        Pattern::Ident { name, .. } => {
            taint.insert(name.clone(), true);
        }
        Pattern::Variant { inner: Some(sub), .. } => mark_pattern_tainted(sub, taint),
        _ => {}
    }
}

fn expr_constructs_record(expr: &Expr, target_name: &str) -> bool {
    match expr {
        Expr::RecordLit { type_name, base, fields, .. } => {
            if type_name == target_name {
                return true;
            }
            if let Some(b) = base {
                if expr_constructs_record(b, target_name) {
                    return true;
                }
            }
            fields.iter().any(|f| expr_constructs_record(&f.value, target_name))
        }
        Expr::Binary { left, right, .. } | Expr::Pipe { left, target: right, .. } => {
            expr_constructs_record(left, target_name) || expr_constructs_record(right, target_name)
        }
        Expr::Unary { operand, .. } | Expr::Try { expr: operand, .. } | Expr::Field { target: operand, .. } => {
            expr_constructs_record(operand, target_name)
        }
        Expr::Index { target, index, .. } => {
            expr_constructs_record(target, target_name) || expr_constructs_record(index, target_name)
        }
        Expr::Call { callee, args, .. } => {
            expr_constructs_record(callee, target_name)
                || args.iter().any(|a| expr_constructs_record(a, target_name))
        }
        Expr::List { elements, .. } => elements.iter().any(|e| expr_constructs_record(e, target_name)),
        Expr::Block(b) => b.items.iter().any(|it| match it {
            BlockItem::Let(l) => expr_constructs_record(&l.value, target_name),
            BlockItem::Assign { value, .. } => expr_constructs_record(value, target_name),
            BlockItem::Expr(e) => expr_constructs_record(e, target_name),
        }),
        Expr::If { cond, then_block, else_branch, .. } => {
            expr_constructs_record(cond, target_name)
                || then_block.items.iter().any(|it| match it {
                    BlockItem::Let(l) => expr_constructs_record(&l.value, target_name),
                    BlockItem::Assign { value, .. } => expr_constructs_record(value, target_name),
                    BlockItem::Expr(e) => expr_constructs_record(e, target_name),
                })
                || match else_branch {
                    Some(ElseBranch::Block(b)) => b.items.iter().any(|it| match it {
                        BlockItem::Let(l) => expr_constructs_record(&l.value, target_name),
                        BlockItem::Assign { value, .. } => expr_constructs_record(value, target_name),
                        BlockItem::Expr(e) => expr_constructs_record(e, target_name),
                    }),
                    Some(ElseBranch::If(e)) => expr_constructs_record(e, target_name),
                    None => false,
                }
        }
        _ => false,
    }
}
