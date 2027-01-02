//! Transitive per-function effect inference via fixed-point iteration over the call graph.
//!
//! Guarantees that a function reported as `pure` (`effects: []`) cannot touch `fs`, `net`, `env`,
//! `db`, `wasm`, `ffi`, `clock`, `entropy`, or `io.stdout` — directly, transitively, or through
//! first-class function references passed to higher-order helpers like `map`/`filter`/`reduce`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::ast::*;
use crate::capabilities::builtin_capability;

fn builtin_effect(name: &str) -> Option<&'static str> {
    if let Some(cap) = builtin_capability(name) {
        return Some(cap);
    }
    match name {
        "unix_time_ms" => Some("clock"),
        "uuid_v4" | "uuid_v7" => Some("entropy"),
        "print" | "log_info" | "log_warn" | "log_error" => Some("io.stdout"),
        _ => None,
    }
}

fn collect_refs_block(
    block: &Block,
    externs: &BTreeSet<String>,
    user_fns: &BTreeSet<String>,
    locals: &mut Vec<BTreeSet<String>>,
    effects: &mut BTreeSet<String>,
    callees: &mut BTreeSet<String>,
) {
    locals.push(BTreeSet::new());
    for item in &block.items {
        match item {
            BlockItem::Let(l) => {
                collect_refs_expr(&l.value, externs, user_fns, locals, effects, callees);
                locals.last_mut().unwrap().insert(l.name.clone());
            }
            BlockItem::Assign { value, .. } => {
                collect_refs_expr(value, externs, user_fns, locals, effects, callees);
            }
            BlockItem::Expr(e) => {
                collect_refs_expr(e, externs, user_fns, locals, effects, callees);
            }
        }
    }
    locals.pop();
}

fn is_shadowed(name: &str, locals: &[BTreeSet<String>]) -> bool {
    locals.iter().rev().any(|scope| scope.contains(name))
}

fn mark_ident(
    name: &str,
    externs: &BTreeSet<String>,
    user_fns: &BTreeSet<String>,
    locals: &[BTreeSet<String>],
    effects: &mut BTreeSet<String>,
    callees: &mut BTreeSet<String>,
) {
    if is_shadowed(name, locals) {
        return;
    }
    if externs.contains(name) {
        effects.insert("ffi.call".to_string());
    } else if let Some(eff) = builtin_effect(name) {
        effects.insert(eff.to_string());
    } else if user_fns.contains(name) {
        callees.insert(name.to_string());
    }
}

fn collect_refs_expr(
    expr: &Expr,
    externs: &BTreeSet<String>,
    user_fns: &BTreeSet<String>,
    locals: &mut Vec<BTreeSet<String>>,
    effects: &mut BTreeSet<String>,
    callees: &mut BTreeSet<String>,
) {
    match expr {
        Expr::Ident { name, .. } => {
            mark_ident(name, externs, user_fns, locals, effects, callees);
        }
        Expr::Call { callee, args, .. } => {
            collect_refs_expr(callee, externs, user_fns, locals, effects, callees);
            for a in args {
                collect_refs_expr(a, externs, user_fns, locals, effects, callees);
            }
        }
        Expr::Pipe { left, target, .. } => {
            collect_refs_expr(left, externs, user_fns, locals, effects, callees);
            collect_refs_expr(target, externs, user_fns, locals, effects, callees);
        }
        Expr::Binary { left, right, .. } => {
            collect_refs_expr(left, externs, user_fns, locals, effects, callees);
            collect_refs_expr(right, externs, user_fns, locals, effects, callees);
        }
        Expr::Unary { operand, .. } | Expr::Try { expr: operand, .. } | Expr::Field { target: operand, .. } => {
            collect_refs_expr(operand, externs, user_fns, locals, effects, callees);
        }
        Expr::Index { target, index, .. } => {
            collect_refs_expr(target, externs, user_fns, locals, effects, callees);
            collect_refs_expr(index, externs, user_fns, locals, effects, callees);
        }
        Expr::List { elements, .. } => {
            for el in elements {
                collect_refs_expr(el, externs, user_fns, locals, effects, callees);
            }
        }
        Expr::RecordLit { base, fields, .. } => {
            if let Some(b) = base {
                collect_refs_expr(b, externs, user_fns, locals, effects, callees);
            }
            for f in fields {
                collect_refs_expr(&f.value, externs, user_fns, locals, effects, callees);
            }
        }
        Expr::For { var, iter, body, .. } => {
            collect_refs_expr(iter, externs, user_fns, locals, effects, callees);
            locals.push(BTreeSet::new());
            locals.last_mut().unwrap().insert(var.clone());
            collect_refs_block(body, externs, user_fns, locals, effects, callees);
            locals.pop();
        }
        Expr::Loop { max_iters, body, else_branch, .. } => {
            collect_refs_expr(max_iters, externs, user_fns, locals, effects, callees);
            collect_refs_block(body, externs, user_fns, locals, effects, callees);
            if let Some(eb) = else_branch {
                collect_refs_block(eb, externs, user_fns, locals, effects, callees);
            }
        }
        Expr::Sandbox { options, body, .. } => {
            for (_, v) in options {
                collect_refs_expr(v, externs, user_fns, locals, effects, callees);
            }
            collect_refs_block(body, externs, user_fns, locals, effects, callees);
        }
        Expr::DryRun { body, .. } => {
            collect_refs_block(body, externs, user_fns, locals, effects, callees);
        }
        Expr::Break { value: Some(v), .. } => {
            collect_refs_expr(v, externs, user_fns, locals, effects, callees);
        }
        Expr::Block(b) => collect_refs_block(b, externs, user_fns, locals, effects, callees),
        Expr::If { cond, then_block, else_branch, .. } => {
            collect_refs_expr(cond, externs, user_fns, locals, effects, callees);
            collect_refs_block(then_block, externs, user_fns, locals, effects, callees);
            match else_branch {
                Some(ElseBranch::Block(b)) => collect_refs_block(b, externs, user_fns, locals, effects, callees),
                Some(ElseBranch::If(e)) => collect_refs_expr(e, externs, user_fns, locals, effects, callees),
                None => {}
            }
        }
        Expr::Match { subject, arms, .. } => {
            collect_refs_expr(subject, externs, user_fns, locals, effects, callees);
            for arm in arms {
                locals.push(BTreeSet::new());
                collect_pattern_bindings(&arm.pattern, locals.last_mut().unwrap());
                match &arm.body {
                    ArmBody::Block(b) => collect_refs_block(b, externs, user_fns, locals, effects, callees),
                    ArmBody::Expr(e) => collect_refs_expr(e, externs, user_fns, locals, effects, callees),
                }
                locals.pop();
            }
        }
        Expr::Lambda { params, body, .. } => {
            let mut scope = BTreeSet::new();
            for p in params {
                scope.insert(p.name.clone());
            }
            locals.push(scope);
            match body.as_ref() {
                ArmBody::Block(b) => collect_refs_block(b, externs, user_fns, locals, effects, callees),
                ArmBody::Expr(e) => collect_refs_expr(e, externs, user_fns, locals, effects, callees),
            }
            locals.pop();
        }
        _ => {}
    }
}

fn collect_pattern_bindings(pat: &Pattern, scope: &mut BTreeSet<String>) {
    match pat {
        Pattern::Ident { name, .. } => {
            scope.insert(name.clone());
        }
        Pattern::Variant { inner: Some(sub), .. } => {
            collect_pattern_bindings(sub, scope);
        }
        _ => {}
    }
}

/// Infers sorted transitive effect sets for every top-level `fn` and `extern fn`.
pub fn infer_effects(program: &Program) -> BTreeMap<String, Vec<String>> {
    let mut externs = BTreeSet::new();
    let mut user_fns = BTreeSet::new();
    for item in &program.items {
        match item {
            TopItem::ExternFn(e) => {
                externs.insert(e.name.clone());
            }
            TopItem::Fn(f) => {
                user_fns.insert(f.name.clone());
            }
            _ => {}
        }
    }

    let mut direct: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut call_graph: HashMap<String, BTreeSet<String>> = HashMap::new();

    for e in &externs {
        let mut s = BTreeSet::new();
        s.insert("ffi.call".to_string());
        direct.insert(e.clone(), s);
    }

    for item in &program.items {
        if let TopItem::Fn(f) = item {
            let mut effs = BTreeSet::new();
            let mut callees = BTreeSet::new();
            let mut param_scope = BTreeSet::new();
            for p in &f.params {
                param_scope.insert(p.name.clone());
            }
            let mut locals = vec![param_scope];
            for c in &f.contracts {
                collect_refs_expr(&c.expr, &externs, &user_fns, &mut locals, &mut effs, &mut callees);
            }
            collect_refs_block(&f.body, &externs, &user_fns, &mut locals, &mut effs, &mut callees);
            direct.insert(f.name.clone(), effs);
            call_graph.insert(f.name.clone(), callees);
        }
    }

    // Fixed-point propagation across call graph (terminates cleanly even on mutual recursion).
    let mut changed = true;
    while changed {
        changed = false;
        let snapshot = direct.clone();
        for (fn_name, callees) in &call_graph {
            let entry = direct.get_mut(fn_name).unwrap();
            for callee in callees {
                if let Some(ceffs) = snapshot.get(callee) {
                    for eff in ceffs {
                        if entry.insert(eff.clone()) {
                            changed = true;
                        }
                    }
                }
            }
        }
    }

    direct
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect()
}

/// Builds the direct user-function call graph (caller -> sorted callees).
pub fn call_graph(program: &Program) -> BTreeMap<String, Vec<String>> {
    let mut externs = BTreeSet::new();
    let mut user_fns = BTreeSet::new();
    for item in &program.items {
        match item {
            TopItem::ExternFn(e) => { externs.insert(e.name.clone()); }
            TopItem::Fn(f) => { user_fns.insert(f.name.clone()); }
            _ => {}
        }
    }
    let mut graph = BTreeMap::new();
    for item in &program.items {
        if let TopItem::Fn(f) = item {
            let mut effs = BTreeSet::new();
            let mut callees = BTreeSet::new();
            let mut param_scope = BTreeSet::new();
            for p in &f.params {
                param_scope.insert(p.name.clone());
            }
            let mut locals = vec![param_scope];
            for c in &f.contracts {
                collect_refs_expr(&c.expr, &externs, &user_fns, &mut locals, &mut effs, &mut callees);
            }
            collect_refs_block(&f.body, &externs, &user_fns, &mut locals, &mut effs, &mut callees);
            graph.insert(f.name.clone(), callees.into_iter().collect());
        }
    }
    graph
}

/// Computes transitive reverse dependencies of `target` (function or extern name):
/// returns `(affected_functions, affected_test_names)`.
pub fn reverse_deps(program: &Program, target: &str) -> (Vec<String>, Vec<String>) {
    let mut externs = BTreeSet::new();
    let mut user_fns = BTreeSet::new();
    for item in &program.items {
        match item {
            TopItem::ExternFn(e) => { externs.insert(e.name.clone()); }
            TopItem::Fn(f) => { user_fns.insert(f.name.clone()); }
            _ => {}
        }
    }
    let cg = call_graph(program);
    let mut rev: HashMap<String, BTreeSet<String>> = HashMap::new();
    for (caller, callees) in &cg {
        for callee in callees {
            rev.entry(callee.clone()).or_default().insert(caller.clone());
        }
    }

    let mut impacted: BTreeSet<String> = BTreeSet::new();
    let mut stack = vec![target.to_string()];
    while let Some(cur) = stack.pop() {
        if let Some(callers) = rev.get(&cur) {
            for c in callers {
                if impacted.insert(c.clone()) {
                    stack.push(c.clone());
                }
            }
        }
    }

    let mut affected_tests = BTreeSet::new();
    let mut target_set = impacted.clone();
    target_set.insert(target.to_string());
    for item in &program.items {
        if let TopItem::Test(t) = item {
            let mut effs = BTreeSet::new();
            let mut callees = BTreeSet::new();
            let mut locals = vec![BTreeSet::new()];
            collect_refs_block(&t.body, &externs, &user_fns, &mut locals, &mut effs, &mut callees);
            if callees.iter().any(|c| target_set.contains(c)) {
                affected_tests.insert(t.name.clone());
            }
        }
    }

    (impacted.into_iter().collect(), affected_tests.into_iter().collect())
}
