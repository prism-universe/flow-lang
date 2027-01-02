//! Zero-dependency constant + flow-sensitive interval/sign static contract prover for Flow.

use std::collections::{HashMap, HashSet};

use crate::ast::*;
use crate::error::{FlowError, SourceSpan};

#[derive(Debug, Clone, PartialEq)]
pub enum StaticVal {
    Int(i64),
    Float(f64),
    Str(String),
    Bool(bool),
    List(Vec<StaticVal>),
    Record(HashMap<String, StaticVal>),
    Unknown,
}

impl StaticVal {
    fn display_short(&self) -> String {
        match self {
            StaticVal::Int(i) => i.to_string(),
            StaticVal::Float(f) => f.to_string(),
            StaticVal::Str(s) => s.clone(),
            StaticVal::Bool(b) => b.to_string(),
            _ => "<value>".to_string(),
        }
    }
}

/// Integer interval abstraction [min, max] with optional non-zero fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntRange {
    pub min: Option<i64>, // None = -inf
    pub max: Option<i64>, // None = +inf
    pub not_zero: bool,
}

impl IntRange {
    pub const fn top() -> Self {
        Self { min: None, max: None, not_zero: false }
    }

    pub const fn exact(v: i64) -> Self {
        Self { min: Some(v), max: Some(v), not_zero: v != 0 }
    }

    pub fn is_zero(&self) -> bool {
        self.min == Some(0) && self.max == Some(0)
    }

    pub fn definitely_non_zero(&self) -> bool {
        if self.not_zero {
            return true;
        }
        matches!(self.min, Some(lo) if lo > 0) || matches!(self.max, Some(hi) if hi < 0)
    }

    fn with_bounds(min: Option<i64>, max: Option<i64>, mut not_zero: bool) -> Self {
        if matches!(min, Some(lo) if lo > 0) || matches!(max, Some(hi) if hi < 0) {
            not_zero = true;
        }
        Self { min, max, not_zero }
    }

    pub fn intersect(&self, other: &Self) -> Self {
        let min = match (self.min, other.min) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        let max = match (self.max, other.max) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        Self::with_bounds(min, max, self.not_zero || other.not_zero)
    }

    pub fn join(&self, other: &Self) -> Self {
        let min = match (self.min, other.min) {
            (Some(a), Some(b)) => Some(a.min(b)),
            _ => None,
        };
        let max = match (self.max, other.max) {
            (Some(a), Some(b)) => Some(a.max(b)),
            _ => None,
        };
        Self::with_bounds(min, max, self.definitely_non_zero() && other.definitely_non_zero())
    }

    pub fn neg(&self) -> Self {
        // Two's complement: -i64::MIN wraps to i64::MIN, so unbounded or i64::MIN min cannot prove bounds.
        if self.min.is_none() || self.min == Some(i64::MIN) {
            return Self::with_bounds(None, None, self.definitely_non_zero());
        }
        let min = self.max.and_then(|v| v.checked_neg());
        let max = self.min.and_then(|v| v.checked_neg());
        Self::with_bounds(min, max, self.definitely_non_zero())
    }

    pub fn add(&self, other: &Self) -> Self {
        // Sound under wrapping 64-bit i64 arithmetic: bail to top if either side can overflow i64.
        let lo_may_wrap = match (self.min, other.min) {
            (Some(a), Some(b)) => a.checked_add(b).is_none(),
            (None, b) => b.unwrap_or(-1) < 0,
            (a, None) => a.unwrap_or(-1) < 0,
        };
        let hi_may_wrap = match (self.max, other.max) {
            (Some(a), Some(b)) => a.checked_add(b).is_none(),
            (None, b) => b.unwrap_or(1) > 0,
            (a, None) => a.unwrap_or(1) > 0,
        };
        if lo_may_wrap || hi_may_wrap {
            return Self::top();
        }
        let min = match (self.min, other.min) {
            (Some(a), Some(b)) => a.checked_add(b),
            _ => None,
        };
        let max = match (self.max, other.max) {
            (Some(a), Some(b)) => a.checked_add(b),
            _ => None,
        };
        Self::with_bounds(min, max, false)
    }

    pub fn sub(&self, other: &Self) -> Self {
        self.add(&other.neg())
    }

    pub fn mul(&self, other: &Self) -> Self {
        if let (Some(a1), Some(a2), Some(b1), Some(b2)) = (self.min, self.max, other.min, other.max) {
            let prods = [
                a1.checked_mul(b1),
                a1.checked_mul(b2),
                a2.checked_mul(b1),
                a2.checked_mul(b2),
            ];
            if prods.iter().all(|p| p.is_some()) {
                let ps: Vec<i64> = prods.into_iter().map(|p| p.unwrap()).collect();
                let lo = *ps.iter().min().unwrap();
                let hi = *ps.iter().max().unwrap();
                return Self::with_bounds(Some(lo), Some(hi), self.definitely_non_zero() && other.definitely_non_zero());
            }
        }
        Self::with_bounds(None, None, self.definitely_non_zero() && other.definitely_non_zero())
    }
}

#[derive(Debug, Clone)]
pub struct ContractProof {
    pub fn_name: String,
    pub kind: String,
    pub status: &'static str, // "proven" | "runtime" | "violated"
}

pub fn eval_range_expr(expr: &Expr, env: &HashMap<String, IntRange>) -> IntRange {
    match expr {
        Expr::Int { value, .. } => IntRange::exact(*value),
        Expr::Ident { name, .. } => env.get(name).copied().unwrap_or_else(IntRange::top),
        Expr::Unary { op, operand, .. } if op == "-" => eval_range_expr(operand, env).neg(),
        Expr::Binary { op, left, right, .. } => {
            let l = eval_range_expr(left, env);
            let r = eval_range_expr(right, env);
            match op.as_str() {
                "+" => l.add(&r),
                "-" => l.sub(&r),
                "*" => l.mul(&r),
                _ => IntRange::top(),
            }
        }
        Expr::If { cond, then_block, else_branch, .. } => {
            if let Some(b) = prove_bool(cond, env) {
                if b {
                    return eval_range_block(then_block, env);
                }
                return match else_branch {
                    Some(ElseBranch::Block(blk)) => eval_range_block(blk, env),
                    Some(ElseBranch::If(e)) => eval_range_expr(e, env),
                    None => IntRange::top(),
                };
            }
            let mut then_env = env.clone();
            narrow_env(cond, true, &mut then_env);
            let tr = eval_range_block(then_block, &then_env);
            let er = match else_branch {
                Some(ElseBranch::Block(blk)) => {
                    let mut else_env = env.clone();
                    narrow_env(cond, false, &mut else_env);
                    eval_range_block(blk, &else_env)
                }
                Some(ElseBranch::If(e)) => {
                    let mut else_env = env.clone();
                    narrow_env(cond, false, &mut else_env);
                    eval_range_expr(e, &else_env)
                }
                None => IntRange::top(),
            };
            tr.join(&er)
        }
        Expr::Call { callee, args, .. } => {
            if let Expr::Ident { name, .. } = callee.as_ref() {
                if name == "len" || name == "len_str" {
                    if let Some(a) = args.first() {
                        match a {
                            Expr::List { elements, .. } if name == "len" => {
                                return IntRange::exact(elements.len() as i64);
                            }
                            Expr::Str { value, .. } if name == "len_str" => {
                                return IntRange::exact(value.chars().count() as i64);
                            }
                            _ => {}
                        }
                    }
                    return IntRange::with_bounds(Some(0), None, false);
                }
            }
            IntRange::top()
        }
        Expr::Match { arms, .. } => {
            let mut acc: Option<IntRange> = None;
            for arm in arms {
                let r = match &arm.body {
                    ArmBody::Block(b) => eval_range_block(b, env),
                    ArmBody::Expr(e) => eval_range_expr(e, env),
                };
                acc = Some(match acc {
                    Some(prev) => prev.join(&r),
                    None => r,
                });
            }
            acc.unwrap_or_else(IntRange::top)
        }
        Expr::Block(b) => eval_range_block(b, env),
        _ => IntRange::top(),
    }
}

pub fn eval_range_block(block: &Block, parent: &HashMap<String, IntRange>) -> IntRange {
    let mut env = parent.clone();
    let mut last = IntRange::top();
    for item in &block.items {
        match item {
            BlockItem::Let(l) => {
                let r = eval_range_expr(&l.value, &env);
                env.insert(l.name.clone(), r);
                last = IntRange::top();
            }
            BlockItem::Assign { name, value, .. } => {
                let r = eval_range_expr(value, &env);
                env.insert(name.clone(), r);
                last = IntRange::top();
            }
            BlockItem::Expr(e) => {
                last = eval_range_expr(e, &env);
                let mut mutated = HashSet::new();
                collect_assigned_vars_expr(e, &mut mutated);
                for mv in mutated {
                    env.insert(mv, IntRange::top());
                }
            }
        }
    }
    last
}

fn invert_cmp(op: &str) -> Option<&'static str> {
    match op {
        "<" => Some(">="),
        "<=" => Some(">"),
        ">" => Some("<="),
        ">=" => Some("<"),
        "==" => Some("!="),
        "!=" => Some("=="),
        _ => None,
    }
}

fn flip_cmp(op: &str) -> Option<&'static str> {
    match op {
        "<" => Some(">"),
        "<=" => Some(">="),
        ">" => Some("<"),
        ">=" => Some("<="),
        "==" => Some("=="),
        "!=" => Some("!="),
        _ => None,
    }
}

/// Apply flow-sensitive integer interval narrowing from a boolean guard.
pub fn narrow_env(expr: &Expr, truth: bool, env: &mut HashMap<String, IntRange>) {
    match expr {
        Expr::Unary { op, operand, .. } if op == "!" => narrow_env(operand, !truth, env),
        Expr::Binary { op, left, right, .. } => {
            if op == "&&" && truth {
                narrow_env(left, true, env);
                narrow_env(right, true, env);
                return;
            }
            if op == "||" && !truth {
                narrow_env(left, false, env);
                narrow_env(right, false, env);
                return;
            }
            let eff_op = if truth {
                op.as_str()
            } else {
                match invert_cmp(op) {
                    Some(inv) => inv,
                    None => return,
                }
            };
            // Ident <op> IntExpr
            if let Expr::Ident { name, .. } = left.as_ref() {
                let rhs = eval_range_expr(right, env);
                let cur = env.get(name).copied().unwrap_or_else(IntRange::top);
                let narrowed = apply_cmp_constraint(cur, eff_op, rhs);
                env.insert(name.clone(), narrowed);
            }
            // IntExpr <op> Ident
            if let Expr::Ident { name, .. } = right.as_ref() {
                if let Some(flipped) = flip_cmp(eff_op) {
                    let lhs = eval_range_expr(left, env);
                    let cur = env.get(name).copied().unwrap_or_else(IntRange::top);
                    let narrowed = apply_cmp_constraint(cur, flipped, lhs);
                    env.insert(name.clone(), narrowed);
                }
            }
        }
        _ => {}
    }
}

fn apply_cmp_constraint(cur: IntRange, op: &str, rhs: IntRange) -> IntRange {
    let constr = match op {
        "<" => IntRange::with_bounds(None, rhs.max.and_then(|v| v.checked_sub(1)), false),
        "<=" => IntRange::with_bounds(None, rhs.max, false),
        ">" => IntRange::with_bounds(rhs.min.and_then(|v| v.checked_add(1)), None, false),
        ">=" => IntRange::with_bounds(rhs.min, None, false),
        "==" => rhs,
        "!=" if rhs.is_zero() => IntRange::with_bounds(None, None, true),
        _ => IntRange::top(),
    };
    cur.intersect(&constr)
}

/// Three-valued static prover for boolean contract expressions over IntRange intervals.
pub fn prove_bool(expr: &Expr, env: &HashMap<String, IntRange>) -> Option<bool> {
    match expr {
        Expr::Bool { value, .. } => Some(*value),
        Expr::Unary { op, operand, .. } if op == "!" => prove_bool(operand, env).map(|b| !b),
        Expr::Binary { op, left, right, .. } => {
            if op == "&&" {
                let l = prove_bool(left, env);
                if l == Some(false) {
                    return Some(false);
                }
                let r = prove_bool(right, env);
                if r == Some(false) {
                    return Some(false);
                }
                return if l == Some(true) && r == Some(true) { Some(true) } else { None };
            }
            if op == "||" {
                let l = prove_bool(left, env);
                if l == Some(true) {
                    return Some(true);
                }
                let r = prove_bool(right, env);
                if r == Some(true) {
                    return Some(true);
                }
                return if l == Some(false) && r == Some(false) { Some(false) } else { None };
            }
            let l = eval_range_expr(left, env);
            let r = eval_range_expr(right, env);
            match op.as_str() {
                "<" => {
                    if let (Some(lm), Some(rm)) = (l.max, r.min) {
                        if lm < rm {
                            return Some(true);
                        }
                    }
                    if let (Some(lm), Some(rm)) = (l.min, r.max) {
                        if lm >= rm {
                            return Some(false);
                        }
                    }
                    None
                }
                "<=" => {
                    if let (Some(lm), Some(rm)) = (l.max, r.min) {
                        if lm <= rm {
                            return Some(true);
                        }
                    }
                    if let (Some(lm), Some(rm)) = (l.min, r.max) {
                        if lm > rm {
                            return Some(false);
                        }
                    }
                    None
                }
                ">" => {
                    if let (Some(lm), Some(rm)) = (l.min, r.max) {
                        if lm > rm {
                            return Some(true);
                        }
                    }
                    if let (Some(lm), Some(rm)) = (l.max, r.min) {
                        if lm <= rm {
                            return Some(false);
                        }
                    }
                    None
                }
                ">=" => {
                    if let (Some(lm), Some(rm)) = (l.min, r.max) {
                        if lm >= rm {
                            return Some(true);
                        }
                    }
                    if let (Some(lm), Some(rm)) = (l.max, r.min) {
                        if lm < rm {
                            return Some(false);
                        }
                    }
                    None
                }
                "==" => {
                    if l.min == l.max && r.min == r.max && l.min.is_some() && r.min.is_some() {
                        return Some(l.min == r.min);
                    }
                    if matches!((l.max, r.min), (Some(a), Some(b)) if a < b)
                        || matches!((r.max, l.min), (Some(a), Some(b)) if a < b)
                    {
                        return Some(false);
                    }
                    if (l.is_zero() && r.definitely_non_zero()) || (r.is_zero() && l.definitely_non_zero()) {
                        return Some(false);
                    }
                    None
                }
                "!=" => {
                    if l.min == l.max && r.min == r.max && l.min.is_some() && r.min.is_some() {
                        return Some(l.min != r.min);
                    }
                    if matches!((l.max, r.min), (Some(a), Some(b)) if a < b)
                        || matches!((r.max, l.min), (Some(a), Some(b)) if a < b)
                    {
                        return Some(true);
                    }
                    if (l.is_zero() && r.definitely_non_zero()) || (r.is_zero() && l.definitely_non_zero()) {
                        return Some(true);
                    }
                    None
                }
                _ => None,
            }
        }
        _ => None,
    }
}

pub fn try_eval_static(expr: &Expr, env: &HashMap<String, StaticVal>) -> StaticVal {
    match expr {
        Expr::Int { value, .. } => StaticVal::Int(*value),
        Expr::Float { value, .. } => StaticVal::Float(*value),
        Expr::Str { value, .. } => StaticVal::Str(value.clone()),
        Expr::Bool { value, .. } => StaticVal::Bool(*value),
        Expr::Ident { name, .. } => env.get(name).cloned().unwrap_or(StaticVal::Unknown),
        Expr::List { elements, .. } => {
            let mut vals = Vec::with_capacity(elements.len());
            for el in elements {
                let v = try_eval_static(el, env);
                if v == StaticVal::Unknown {
                    return StaticVal::Unknown;
                }
                vals.push(v);
            }
            StaticVal::List(vals)
        }
        Expr::RecordLit { base: None, fields, .. } => {
            let mut map = HashMap::new();
            for f in fields {
                let v = try_eval_static(&f.value, env);
                if v == StaticVal::Unknown {
                    return StaticVal::Unknown;
                }
                map.insert(f.name.clone(), v);
            }
            StaticVal::Record(map)
        }
        Expr::Field { target, field, .. } => match try_eval_static(target, env) {
            StaticVal::Record(m) => m.get(field).cloned().unwrap_or(StaticVal::Unknown),
            _ => StaticVal::Unknown,
        },
        Expr::Index { target, index, .. } => match (try_eval_static(target, env), try_eval_static(index, env)) {
            (StaticVal::List(xs), StaticVal::Int(i)) if i >= 0 && (i as usize) < xs.len() => xs[i as usize].clone(),
            _ => StaticVal::Unknown,
        },
        Expr::Unary { op, operand, .. } => match (op.as_str(), try_eval_static(operand, env)) {
            ("!", StaticVal::Bool(b)) => StaticVal::Bool(!b),
            ("-", StaticVal::Int(i)) => StaticVal::Int(-i),
            ("-", StaticVal::Float(f)) => StaticVal::Float(-f),
            _ => StaticVal::Unknown,
        },
        Expr::Binary { op, left, right, .. } => {
            if op == "&&" {
                let l = try_eval_static(left, env);
                if l == StaticVal::Bool(false) {
                    return StaticVal::Bool(false);
                }
                let r = try_eval_static(right, env);
                if r == StaticVal::Bool(false) {
                    return StaticVal::Bool(false);
                }
                return if l == StaticVal::Bool(true) && r == StaticVal::Bool(true) {
                    StaticVal::Bool(true)
                } else {
                    StaticVal::Unknown
                };
            }
            if op == "||" {
                let l = try_eval_static(left, env);
                if l == StaticVal::Bool(true) {
                    return StaticVal::Bool(true);
                }
                let r = try_eval_static(right, env);
                if r == StaticVal::Bool(true) {
                    return StaticVal::Bool(true);
                }
                return if l == StaticVal::Bool(false) && r == StaticVal::Bool(false) {
                    StaticVal::Bool(false)
                } else {
                    StaticVal::Unknown
                };
            }
            let l = try_eval_static(left, env);
            let r = try_eval_static(right, env);
            match (op.as_str(), l, r) {
                ("+", StaticVal::Int(a), StaticVal::Int(b)) => StaticVal::Int(a + b),
                ("+", StaticVal::Float(a), StaticVal::Float(b)) => StaticVal::Float(a + b),
                ("+", StaticVal::Str(a), StaticVal::Str(b)) => StaticVal::Str(format!("{}{}", a, b)),
                ("-", StaticVal::Int(a), StaticVal::Int(b)) => StaticVal::Int(a - b),
                ("-", StaticVal::Float(a), StaticVal::Float(b)) => StaticVal::Float(a - b),
                ("*", StaticVal::Int(a), StaticVal::Int(b)) => StaticVal::Int(a * b),
                ("*", StaticVal::Float(a), StaticVal::Float(b)) => StaticVal::Float(a * b),
                ("/", StaticVal::Int(a), StaticVal::Int(b)) if b != 0 => StaticVal::Int(a.div_euclid(b)),
                ("/", StaticVal::Float(a), StaticVal::Float(b)) if b != 0.0 => StaticVal::Float(a / b),
                ("%", StaticVal::Int(a), StaticVal::Int(b)) if b != 0 => StaticVal::Int(a.rem_euclid(b)),
                ("==", a, b) if a != StaticVal::Unknown && b != StaticVal::Unknown => StaticVal::Bool(a == b),
                ("!=", a, b) if a != StaticVal::Unknown && b != StaticVal::Unknown => StaticVal::Bool(a != b),
                ("<", StaticVal::Int(a), StaticVal::Int(b)) => StaticVal::Bool(a < b),
                ("<", StaticVal::Float(a), StaticVal::Float(b)) => StaticVal::Bool(a < b),
                ("<=", StaticVal::Int(a), StaticVal::Int(b)) => StaticVal::Bool(a <= b),
                ("<=", StaticVal::Float(a), StaticVal::Float(b)) => StaticVal::Bool(a <= b),
                (">", StaticVal::Int(a), StaticVal::Int(b)) => StaticVal::Bool(a > b),
                (">", StaticVal::Float(a), StaticVal::Float(b)) => StaticVal::Bool(a > b),
                (">=", StaticVal::Int(a), StaticVal::Int(b)) => StaticVal::Bool(a >= b),
                (">=", StaticVal::Float(a), StaticVal::Float(b)) => StaticVal::Bool(a >= b),
                _ => StaticVal::Unknown,
            }
        }
        Expr::If { cond, then_block, else_branch, .. } => match try_eval_static(cond, env) {
            StaticVal::Bool(true) => try_eval_block(then_block, env),
            StaticVal::Bool(false) => match else_branch {
                Some(ElseBranch::Block(b)) => try_eval_block(b, env),
                Some(ElseBranch::If(e)) => try_eval_static(e, env),
                None => StaticVal::Unknown,
            },
            _ => StaticVal::Unknown,
        },
        Expr::Block(b) => try_eval_block(b, env),
        _ => StaticVal::Unknown,
    }
}

pub fn try_eval_block(block: &Block, parent: &HashMap<String, StaticVal>) -> StaticVal {
    let mut env = parent.clone();
    let mut last = StaticVal::Unknown;
    for item in &block.items {
        match item {
            BlockItem::Let(l) => {
                let v = try_eval_static(&l.value, &env);
                if v != StaticVal::Unknown {
                    env.insert(l.name.clone(), v);
                } else {
                    env.remove(&l.name);
                }
                last = StaticVal::Unknown;
            }
            BlockItem::Assign { name, value, .. } => {
                let v = try_eval_static(value, &env);
                if v != StaticVal::Unknown {
                    env.insert(name.clone(), v);
                } else {
                    env.remove(name);
                }
                last = StaticVal::Unknown;
            }
            BlockItem::Expr(e) => {
                last = try_eval_static(e, &env);
                let mut mutated = HashSet::new();
                collect_assigned_vars_expr(e, &mut mutated);
                for mv in mutated {
                    env.remove(&mv);
                }
            }
        }
    }
    last
}

pub fn verify_static_call_contracts(
    fn_decl: &FnDecl,
    args: &[&Expr],
    static_env: &HashMap<String, StaticVal>,
    range_env: &HashMap<String, IntRange>,
    call_span: &SourceSpan,
) -> Result<(), FlowError> {
    if !fn_decl.contracts.iter().any(|c| c.kind == "require") {
        return Ok(());
    }
    let mut call_env = HashMap::new();
    let mut call_ranges = HashMap::new();
    for (p, arg) in fn_decl.params.iter().zip(args.iter()) {
        let v = try_eval_static(arg, static_env);
        if v != StaticVal::Unknown {
            call_env.insert(p.name.clone(), v);
        }
        call_ranges.insert(p.name.clone(), eval_range_expr(arg, range_env));
    }
    for c in &fn_decl.contracts {
        if c.kind != "require" {
            continue;
        }
        let violated = try_eval_static(&c.expr, &call_env) == StaticVal::Bool(false)
            || prove_bool(&c.expr, &call_ranges) == Some(false);
        if violated {
            return Err(FlowError::new(
                "ContractViolation",
                "C001",
                format!("Static contract violation: precondition failed in call to '{}'", fn_decl.name),
                Some(call_span.clone()),
            )
            .with_hint(format!(
                "Precondition at {}:{}:{} is statically false for these arguments.",
                c.span.file, c.span.line, c.span.col
            )));
        }
    }
    Ok(())
}

// ==================== Relational Symbolic Prover (Prover 2.0) ====================

/// Normalized ordering facts between identifier names: `(a, op, b)` where `op` in {"<=", "<", "=="}.
#[derive(Debug, Clone, Default)]
struct RelEnv {
    facts: HashSet<(String, &'static str, String)>,
}

impl RelEnv {
    fn add(&mut self, lhs: &str, op: &str, rhs: &str) {
        match op {
            "<=" => {
                self.facts.insert((lhs.to_string(), "<=", rhs.to_string()));
            }
            "<" => {
                self.facts.insert((lhs.to_string(), "<", rhs.to_string()));
                self.facts.insert((lhs.to_string(), "<=", rhs.to_string()));
            }
            ">=" => self.add(rhs, "<=", lhs),
            ">" => self.add(rhs, "<", lhs),
            "==" => {
                self.facts.insert((lhs.to_string(), "==", rhs.to_string()));
                self.facts.insert((rhs.to_string(), "==", lhs.to_string()));
                self.facts.insert((lhs.to_string(), "<=", rhs.to_string()));
                self.facts.insert((rhs.to_string(), "<=", lhs.to_string()));
            }
            _ => {}
        }
    }

    fn remove_var(&mut self, var: &str) {
        self.facts.retain(|(l, _, r)| l != var && r != var);
    }

    fn record_guard(&mut self, expr: &Expr, truth: bool) {
        match expr {
            Expr::Unary { op, operand, .. } if op == "!" => self.record_guard(operand, !truth),
            Expr::Binary { op, left, right, .. } => {
                if op == "&&" && truth {
                    self.record_guard(left, true);
                    self.record_guard(right, true);
                    return;
                }
                if op == "||" && !truth {
                    self.record_guard(left, false);
                    self.record_guard(right, false);
                    return;
                }
                let eff = if truth {
                    op.as_str()
                } else {
                    match invert_cmp(op) {
                        Some(inv) => inv,
                        None => return,
                    }
                };
                if let (Expr::Ident { name: l, .. }, Expr::Ident { name: r, .. }) = (left.as_ref(), right.as_ref()) {
                    self.add(l, eff, r);
                }
            }
            _ => {}
        }
    }

    fn implies(&self, lhs: &str, op: &str, rhs: &str) -> bool {
        if lhs == rhs {
            return matches!(op, "<=" | ">=" | "==");
        }
        // Normalize >= and > to <= and <
        let (a, norm_op, b) = match op {
            ">=" => (rhs, "<=", lhs),
            ">" => (rhs, "<", lhs),
            other => (lhs, other, rhs),
        };
        if self.facts.contains(&(a.to_string(), norm_op, b.to_string())) {
            return true;
        }
        if norm_op == "==" {
            return self.facts.contains(&(a.to_string(), "==", b.to_string()));
        }
        // BFS transitive reachability over `==`, `<=`, `<`
        let mut queue: Vec<(String, bool)> = vec![(a.to_string(), false)]; // (node, saw_strict_lt)
        let mut visited: HashSet<(String, bool)> = HashSet::new();
        while let Some((cur, strict)) = queue.pop() {
            if !visited.insert((cur.clone(), strict)) {
                continue;
            }
            if cur == b && (norm_op == "<=" || strict) {
                return true;
            }
            for (x, fop, y) in &self.facts {
                if x == &cur {
                    let next_strict = strict || *fop == "<";
                    if *fop == "==" || *fop == "<=" || *fop == "<" {
                        queue.push((y.clone(), next_strict));
                    }
                }
            }
        }
        false
    }
}

fn prove_bool_rel(expr: &Expr, r_env: &HashMap<String, IntRange>, rel: &RelEnv) -> Option<bool> {
    if let Some(b) = prove_bool(expr, r_env) {
        return Some(b);
    }
    match expr {
        Expr::Unary { op, operand, .. } if op == "!" => prove_bool_rel(operand, r_env, rel).map(|b| !b),
        Expr::Binary { op, left, right, .. } => {
            if op == "&&" {
                let l = prove_bool_rel(left, r_env, rel);
                if l == Some(false) {
                    return Some(false);
                }
                let r = prove_bool_rel(right, r_env, rel);
                if r == Some(false) {
                    return Some(false);
                }
                return if l == Some(true) && r == Some(true) { Some(true) } else { None };
            }
            if op == "||" {
                let l = prove_bool_rel(left, r_env, rel);
                if l == Some(true) {
                    return Some(true);
                }
                let r = prove_bool_rel(right, r_env, rel);
                if r == Some(true) {
                    return Some(true);
                }
                return if l == Some(false) && r == Some(false) { Some(false) } else { None };
            }
            if let (Expr::Ident { name: l, .. }, Expr::Ident { name: r, .. }) = (left.as_ref(), right.as_ref()) {
                if rel.implies(l, op, r) {
                    return Some(true);
                }
            }
            None
        }
        _ => None,
    }
}

pub fn collect_free_idents(expr: &Expr, out: &mut HashSet<String>) {
    match expr {
        Expr::Ident { name, .. } if name != "result" => {
            out.insert(name.clone());
        }
        Expr::Unary { operand, .. } => collect_free_idents(operand, out),
        Expr::Binary { left, right, .. } => {
            collect_free_idents(left, out);
            collect_free_idents(right, out);
        }
        Expr::Call { callee, args, .. } => {
            collect_free_idents(callee, out);
            for a in args {
                collect_free_idents(a, out);
            }
        }
        Expr::Field { target, .. } => collect_free_idents(target, out),
        Expr::Index { target, index, .. } => {
            collect_free_idents(target, out);
            collect_free_idents(index, out);
        }
        Expr::If { cond, then_block, else_branch, .. } => {
            collect_free_idents(cond, out);
            for it in &then_block.items {
                match it {
                    BlockItem::Let(l) => collect_free_idents(&l.value, out),
                    BlockItem::Assign { name, value, .. } => {
                        out.insert(name.clone());
                        collect_free_idents(value, out);
                    }
                    BlockItem::Expr(e) => collect_free_idents(e, out),
                }
            }
            if let Some(br) = else_branch {
                match br {
                    ElseBranch::Block(b) => {
                        for it in &b.items {
                            match it {
                                BlockItem::Let(l) => collect_free_idents(&l.value, out),
                                BlockItem::Assign { name, value, .. } => {
                                    out.insert(name.clone());
                                    collect_free_idents(value, out);
                                }
                                BlockItem::Expr(e) => collect_free_idents(e, out),
                            }
                        }
                    }
                    ElseBranch::If(e) => collect_free_idents(e, out),
                }
            }
        }
        _ => {}
    }
}

fn prove_expr_postcondition(
    ensure_expr: &Expr,
    ensure_vars: &HashSet<String>,
    body_expr: &Expr,
    r_env: &HashMap<String, IntRange>,
    rel: &RelEnv,
) -> bool {
    match body_expr {
        Expr::If { cond, then_block, else_branch: Some(else_br), .. } => {
            let mut then_r = r_env.clone();
            let mut then_rel = rel.clone();
            narrow_env(cond, true, &mut then_r);
            then_rel.record_guard(cond, true);
            let then_ok = prove_block_postcondition(ensure_expr, ensure_vars, then_block, &then_r, &then_rel);
            if !then_ok {
                return false;
            }
            let mut else_r = r_env.clone();
            let mut else_rel = rel.clone();
            narrow_env(cond, false, &mut else_r);
            else_rel.record_guard(cond, false);
            match else_br {
                ElseBranch::Block(b) => prove_block_postcondition(ensure_expr, ensure_vars, b, &else_r, &else_rel),
                ElseBranch::If(e) => prove_expr_postcondition(ensure_expr, ensure_vars, e, &else_r, &else_rel),
            }
        }
        Expr::Match { arms, .. } if !arms.is_empty() => arms.iter().all(|arm| match &arm.body {
            ArmBody::Block(b) => prove_block_postcondition(ensure_expr, ensure_vars, b, r_env, rel),
            ArmBody::Expr(e) => prove_expr_postcondition(ensure_expr, ensure_vars, e, r_env, rel),
        }),
        Expr::Block(b) => prove_block_postcondition(ensure_expr, ensure_vars, b, r_env, rel),
        Expr::For { .. } | Expr::Loop { .. } | Expr::Break { .. } | Expr::Continue { .. } => false,
        other => {
            let mut er = r_env.clone();
            let mut erel = rel.clone();
            er.insert("result".to_string(), eval_range_expr(other, &er));
            if let Expr::Ident { name, .. } = other {
                erel.add("result", "==", name);
            }
            prove_bool_rel(ensure_expr, &er, &erel) == Some(true)
        }
    }
}

fn prove_block_postcondition(
    ensure_expr: &Expr,
    ensure_vars: &HashSet<String>,
    block: &Block,
    r_env: &HashMap<String, IntRange>,
    rel: &RelEnv,
) -> bool {
    let mut cur_r = r_env.clone();
    let mut cur_rel = rel.clone();
    let n = block.items.len();
    for (i, item) in block.items.iter().enumerate() {
        let is_last = i + 1 == n;
        match item {
            BlockItem::Let(l) => {
                // If a local `let` shadows a variable referenced by `ensure`, bail out soundly to runtime check.
                if ensure_vars.contains(&l.name) {
                    return false;
                }
                let lr = eval_range_expr(&l.value, &cur_r);
                cur_r.remove(&l.name);
                cur_rel.remove_var(&l.name);
                cur_r.insert(l.name.clone(), lr);
                if let Expr::Ident { name, .. } = &l.value {
                    if name != &l.name {
                        cur_rel.add(&l.name, "==", name);
                    }
                }
                if is_last {
                    return false;
                }
            }
            BlockItem::Assign { name, value, .. } => {
                if ensure_vars.contains(name) {
                    return false;
                }
                let vr = eval_range_expr(value, &cur_r);
                cur_r.remove(name);
                cur_rel.remove_var(name);
                cur_r.insert(name.clone(), vr);
                if let Expr::Ident { name: rhs, .. } = value {
                    if rhs != name {
                        cur_rel.add(name, "==", rhs);
                    }
                }
                if is_last {
                    return false;
                }
            }
            BlockItem::Expr(e) => {
                if is_last {
                    return prove_expr_postcondition(ensure_expr, ensure_vars, e, &cur_r, &cur_rel);
                }
                // Soundly bail out on statements containing loops or mutations in non-final position.
                let mut mutated = HashSet::new();
                collect_assigned_vars_expr(e, &mut mutated);
                for mv in mutated {
                    if ensure_vars.contains(&mv) {
                        return false;
                    }
                    cur_r.insert(mv.clone(), IntRange::top());
                    cur_rel.remove_var(&mv);
                }
            }
        }
    }
    false
}

pub fn fn_ensure_return_range(fn_decl: &FnDecl) -> IntRange {
    let mut env: HashMap<String, IntRange> = HashMap::new();
    for c in &fn_decl.contracts {
        if c.kind != "ensure" {
            continue;
        }
        // Fuel contracts (`ensure fuel <= N`) are always verified at runtime (`C004`).
        let mut efree = HashSet::new();
        collect_free_idents(&c.expr, &mut efree);
        if efree.contains("fuel") {
            continue;
        }
        let mut free = HashSet::new();
        collect_free_idents(&c.expr, &mut free);
        // `collect_free_idents` excludes "result", so empty means the clause
        // depends only on `result` and constants (safe to propagate to callers).
        if free.is_empty() {
            narrow_env(&c.expr, true, &mut env);
        }
    }
    env.get("result").copied().unwrap_or_else(IntRange::top)
}

pub fn verify_static_ensure_contracts(fn_decl: &FnDecl) -> Result<Vec<ContractProof>, FlowError> {
    let mut proofs = Vec::new();
    let mut range_env = HashMap::new();
    let mut rel_env = RelEnv::default();
    for c in &fn_decl.contracts {
        if c.kind == "require" {
            narrow_env(&c.expr, true, &mut range_env);
            rel_env.record_guard(&c.expr, true);
            proofs.push(ContractProof {
                fn_name: fn_decl.name.clone(),
                kind: "require".to_string(),
                status: "runtime",
            });
        }
    }

    let const_res = try_eval_block(&fn_decl.body, &HashMap::new());
    let range_res = eval_range_block(&fn_decl.body, &range_env);
    range_env.insert("result".to_string(), range_res);

    let mut const_env = HashMap::new();
    if const_res != StaticVal::Unknown {
        const_env.insert("result".to_string(), const_res.clone());
    }

    for c in &fn_decl.contracts {
        if c.kind != "ensure" {
            continue;
        }
        // Fuel contracts (`ensure fuel <= N`) are always verified at runtime (`C004`).
        let mut efree = HashSet::new();
        collect_free_idents(&c.expr, &mut efree);
        if efree.contains("fuel") {
            proofs.push(ContractProof {
                fn_name: fn_decl.name.clone(),
                kind: "ensure".to_string(),
                status: "runtime",
            });
            continue;
        }
        if const_res != StaticVal::Unknown && try_eval_static(&c.expr, &const_env) == StaticVal::Bool(false) {
            return Err(FlowError::new(
                "ContractViolation",
                "C002",
                format!(
                    "Static contract violation: postcondition in '{}' is always false (result = {})",
                    fn_decl.name,
                    const_res.display_short()
                ),
                Some(c.span.clone()),
            )
            .with_hint("Fix the function body or weaken the 'ensure' contract."));
        }
        match prove_bool_rel(&c.expr, &range_env, &rel_env) {
            Some(true) => proofs.push(ContractProof {
                fn_name: fn_decl.name.clone(),
                kind: "ensure".to_string(),
                status: "proven",
            }),
            Some(false) => {
                return Err(FlowError::new(
                    "ContractViolation",
                    "C002",
                    format!("Static contract violation: postcondition in '{}' is always false by interval analysis", fn_decl.name),
                    Some(c.span.clone()),
                )
                .with_hint("Fix the function body or weaken the 'ensure' contract."));
            }
            None => {
                let mut ensure_vars = HashSet::new();
                collect_free_idents(&c.expr, &mut ensure_vars);
                if prove_block_postcondition(&c.expr, &ensure_vars, &fn_decl.body, &range_env, &rel_env) {
                    proofs.push(ContractProof {
                        fn_name: fn_decl.name.clone(),
                        kind: "ensure".to_string(),
                        status: "proven",
                    });
                } else {
                    proofs.push(ContractProof {
                        fn_name: fn_decl.name.clone(),
                        kind: "ensure".to_string(),
                        status: "runtime",
                    });
                }
            }
        }
    }
    Ok(proofs)
}

#[derive(Debug, Clone)]
pub struct ContractWarning {
    pub fn_name: String,
    pub op: String,
    pub message: String,
    pub span: SourceSpan,
}

fn may_overflow_add(a: IntRange, b: IntRange) -> bool {
    let lo_wrap = match (a.min, b.min) {
        (Some(x), Some(y)) => x.checked_add(y).is_none(),
        (None, Some(y)) => y < 0,
        (Some(x), None) => x < 0,
        (None, None) => true,
    };
    let hi_wrap = match (a.max, b.max) {
        (Some(x), Some(y)) => x.checked_add(y).is_none(),
        (None, Some(y)) => y > 0,
        (Some(x), None) => x > 0,
        (None, None) => true,
    };
    lo_wrap || hi_wrap
}

fn may_overflow_sub(a: IntRange, b: IntRange) -> bool {
    let lo_wrap = match (a.min, b.max) {
        (Some(x), Some(y)) => x.checked_sub(y).is_none(),
        (None, Some(y)) => y > 0,
        (Some(x), None) => x < 0,
        (None, None) => true,
    };
    let hi_wrap = match (a.max, b.min) {
        (Some(x), Some(y)) => x.checked_sub(y).is_none(),
        (None, Some(y)) => y < 0,
        (Some(x), None) => x > 0,
        (None, None) => true,
    };
    lo_wrap || hi_wrap
}

fn may_overflow_mul(a: IntRange, b: IntRange) -> bool {
    match (a.min, a.max, b.min, b.max) {
        (Some(a0), Some(a1), Some(b0), Some(b1)) => {
            a0.checked_mul(b0).is_none()
                || a0.checked_mul(b1).is_none()
                || a1.checked_mul(b0).is_none()
                || a1.checked_mul(b1).is_none()
        }
        _ => true,
    }
}

fn is_int_typed(expr: &Expr, env: &HashMap<String, IntRange>) -> bool {
    match expr {
        Expr::Int { .. } => true,
        Expr::Ident { name, .. } => env.contains_key(name),
        Expr::Unary { op, operand, .. } if op == "-" => is_int_typed(operand, env),
        Expr::Binary { op, left, right, .. } if matches!(op.as_str(), "+" | "-" | "*" | "/" | "%") => {
            is_int_typed(left, env) && is_int_typed(right, env)
        }
        _ => false,
    }
}

fn scan_overflow_expr(
    fn_name: &str,
    expr: &Expr,
    env: &HashMap<String, IntRange>,
    out: &mut Vec<ContractWarning>,
) {
    match expr {
        Expr::Binary { op, left, right, span } => {
            scan_overflow_expr(fn_name, left, env, out);
            scan_overflow_expr(fn_name, right, env, out);
            if matches!(op.as_str(), "+" | "-" | "*") && is_int_typed(left, env) && is_int_typed(right, env) {
                let lr = eval_range_expr(left, env);
                let rr = eval_range_expr(right, env);
                let overflows = match op.as_str() {
                    "+" => may_overflow_add(lr, rr),
                    "-" => may_overflow_sub(lr, rr),
                    "*" => may_overflow_mul(lr, rr),
                    _ => false,
                };
                if overflows {
                    out.push(ContractWarning {
                        fn_name: fn_name.to_string(),
                        op: op.clone(),
                        message: format!(
                            "Unguarded i64 '{}' in '{}' may overflow and raise R001 (add tighter 'require' bounds)",
                            op, fn_name
                        ),
                        span: span.clone(),
                    });
                }
            }
        }
        Expr::Unary { op, operand, span } => {
            scan_overflow_expr(fn_name, operand, env, out);
            if op == "-" && is_int_typed(operand, env) {
                let r = eval_range_expr(operand, env);
                if r.min.is_none() || r.min == Some(i64::MIN) {
                    out.push(ContractWarning {
                        fn_name: fn_name.to_string(),
                        op: "neg".to_string(),
                        message: format!(
                            "Unguarded negation in '{}' may overflow on i64::MIN (R001); add 'require' bound > i64::MIN",
                            fn_name
                        ),
                        span: span.clone(),
                    });
                }
            }
        }
        Expr::If { cond, then_block, else_branch, .. } => {
            scan_overflow_expr(fn_name, cond, env, out);
            let mut tenv = env.clone();
            narrow_env(cond, true, &mut tenv);
            scan_overflow_block(fn_name, then_block, &tenv, out);
            if let Some(eb) = else_branch {
                let mut fenv = env.clone();
                narrow_env(cond, false, &mut fenv);
                match eb {
                    ElseBranch::Block(b) => scan_overflow_block(fn_name, b, &fenv, out),
                    ElseBranch::If(e) => scan_overflow_expr(fn_name, e, &fenv, out),
                }
            }
        }
        Expr::Block(b) => scan_overflow_block(fn_name, b, env, out),
        Expr::Call { callee, args, .. } => {
            scan_overflow_expr(fn_name, callee, env, out);
            for a in args {
                scan_overflow_expr(fn_name, a, env, out);
            }
        }
        Expr::Pipe { left, target, .. } => {
            scan_overflow_expr(fn_name, left, env, out);
            scan_overflow_expr(fn_name, target, env, out);
        }
        Expr::List { elements, .. } => {
            for el in elements {
                scan_overflow_expr(fn_name, el, env, out);
            }
        }
        Expr::Match { subject, arms, .. } => {
            scan_overflow_expr(fn_name, subject, env, out);
            for arm in arms {
                match &arm.body {
                    ArmBody::Block(b) => scan_overflow_block(fn_name, b, env, out),
                    ArmBody::Expr(e) => scan_overflow_expr(fn_name, e, env, out),
                }
            }
        }
        _ => {}
    }
}

fn scan_overflow_block(
    fn_name: &str,
    block: &Block,
    env: &HashMap<String, IntRange>,
    out: &mut Vec<ContractWarning>,
) {
    let mut cur = env.clone();
    for item in &block.items {
        match item {
            BlockItem::Let(l) => {
                scan_overflow_expr(fn_name, &l.value, &cur, out);
                let r = eval_range_expr(&l.value, &cur);
                cur.insert(l.name.clone(), r);
            }
            BlockItem::Assign { name, value, .. } => {
                scan_overflow_expr(fn_name, value, &cur, out);
                let r = eval_range_expr(value, &cur);
                cur.insert(name.clone(), r);
            }
            BlockItem::Expr(e) => {
                scan_overflow_expr(fn_name, e, &cur, out);
                let mut mutated = HashSet::new();
                collect_assigned_vars_expr(e, &mut mutated);
                for mv in mutated {
                    cur.insert(mv, IntRange::top());
                }
            }
        }
    }
}

/// Emits non-fatal warnings for unguarded `i64` arithmetic inside functions with `ensure` contracts.
pub fn collect_overflow_warnings(program: &Program) -> Vec<ContractWarning> {
    let mut warnings = Vec::new();
    for item in &program.items {
        if let TopItem::Fn(f) = item {
            if !f.contracts.iter().any(|c| c.kind == "ensure") {
                continue;
            }
            let mut env = HashMap::new();
            for p in &f.params {
                if matches!(&p.type_ann, TypeNode::Named { name, args, .. } if name == "Int" && args.is_empty()) {
                    env.insert(p.name.clone(), IntRange::top());
                }
            }
            for c in &f.contracts {
                if c.kind == "require" {
                    narrow_env(&c.expr, true, &mut env);
                }
            }
            scan_overflow_block(&f.name, &f.body, &env, &mut warnings);
        }
    }
    warnings
}

/// Collects every variable assigned (`x = ...`) anywhere inside a block (excluding inner lambdas).
pub fn collect_assigned_vars_block(block: &Block, out: &mut HashSet<String>) {
    for item in &block.items {
        match item {
            BlockItem::Let(l) => collect_assigned_vars_expr(&l.value, out),
            BlockItem::Assign { name, value, .. } => {
                out.insert(name.clone());
                collect_assigned_vars_expr(value, out);
            }
            BlockItem::Expr(e) => collect_assigned_vars_expr(e, out),
        }
    }
}

/// Collects every variable assigned (`x = ...`) anywhere inside an expression (excluding inner lambdas).
pub fn collect_assigned_vars_expr(expr: &Expr, out: &mut HashSet<String>) {
    match expr {
        Expr::Block(b) => collect_assigned_vars_block(b, out),
        Expr::If { cond, then_block, else_branch, .. } => {
            collect_assigned_vars_expr(cond, out);
            collect_assigned_vars_block(then_block, out);
            match else_branch {
                Some(ElseBranch::Block(b)) => collect_assigned_vars_block(b, out),
                Some(ElseBranch::If(e)) => collect_assigned_vars_expr(e, out),
                None => {}
            }
        }
        Expr::For { iter, body, .. } => {
            collect_assigned_vars_expr(iter, out);
            collect_assigned_vars_block(body, out);
        }
        Expr::Loop { max_iters, body, else_branch, .. } => {
            collect_assigned_vars_expr(max_iters, out);
            collect_assigned_vars_block(body, out);
            if let Some(eb) = else_branch {
                collect_assigned_vars_block(eb, out);
            }
        }
        Expr::Sandbox { options, body, .. } => {
            for (_, v) in options {
                collect_assigned_vars_expr(v, out);
            }
            collect_assigned_vars_block(body, out);
        }
        Expr::DryRun { body, .. } => {
            collect_assigned_vars_block(body, out);
        }
        Expr::Match { subject, arms, .. } => {
            collect_assigned_vars_expr(subject, out);
            for arm in arms {
                match &arm.body {
                    ArmBody::Block(b) => collect_assigned_vars_block(b, out),
                    ArmBody::Expr(e) => collect_assigned_vars_expr(e, out),
                }
            }
        }
        Expr::Binary { left, right, .. } | Expr::Pipe { left, target: right, .. } => {
            collect_assigned_vars_expr(left, out);
            collect_assigned_vars_expr(right, out);
        }
        Expr::Unary { operand, .. } | Expr::Try { expr: operand, .. } | Expr::Field { target: operand, .. } => {
            collect_assigned_vars_expr(operand, out);
        }
        Expr::Index { target, index, .. } => {
            collect_assigned_vars_expr(target, out);
            collect_assigned_vars_expr(index, out);
        }
        Expr::Call { callee, args, .. } => {
            collect_assigned_vars_expr(callee, out);
            for a in args {
                collect_assigned_vars_expr(a, out);
            }
        }
        Expr::List { elements, .. } => {
            for e in elements {
                collect_assigned_vars_expr(e, out);
            }
        }
        Expr::RecordLit { base, fields, .. } => {
            if let Some(b) = base {
                collect_assigned_vars_expr(b, out);
            }
            for f in fields {
                collect_assigned_vars_expr(&f.value, out);
            }
        }
        Expr::Break { value: Some(v), .. } => collect_assigned_vars_expr(v, out),
        // Lambdas cannot capture mutable variables (`T021`), so assignments inside them are strictly local.
        _ => {}
    }
}

/// Checks record `require` invariants statically against a record literal's provided field values.
/// Returns `Err(C003)` if any invariant is statically proven false.
/// Returns `Ok(proven)` where `proven[i]` is true iff invariant `i` is statically proven true (elidable!).
pub fn verify_record_invariants_static(
    type_name: &str,
    invariants: &[Contract],
    field_exprs: &HashMap<String, &Expr>,
    static_env: &HashMap<String, StaticVal>,
    range_env: &HashMap<String, IntRange>,
    span: &SourceSpan,
) -> Result<Vec<bool>, FlowError> {
    let mut senv = HashMap::new();
    let mut renv = HashMap::new();
    let mut rel = RelEnv::default();
    for (fname, fexpr) in field_exprs {
        let sv = try_eval_static(fexpr, static_env);
        if sv != StaticVal::Unknown {
            senv.insert(fname.clone(), sv);
        }
        renv.insert(fname.clone(), eval_range_expr(fexpr, range_env));
    }
    // Note: simple single-var relational facts across fields aren't needed unless both are direct idents.
    let mut proven = Vec::with_capacity(invariants.len());
    for inv in invariants {
        match try_eval_static(&inv.expr, &senv) {
            StaticVal::Bool(false) => {
                return Err(FlowError::new(
                    "ContractViolation",
                    "C003",
                    format!("Static invariant violation while constructing record '{}'", type_name),
                    Some(span.clone()),
                )
                .with_hint(format!("Invariant defined at {}:{} is statically false.", inv.span.file, inv.span.line)));
            }
            StaticVal::Bool(true) => {
                proven.push(true);
                continue;
            }
            _ => {}
        }
        match prove_bool_rel(&inv.expr, &renv, &rel) {
            Some(false) => {
                return Err(FlowError::new(
                    "ContractViolation",
                    "C003",
                    format!("Static invariant violation while constructing record '{}'", type_name),
                    Some(span.clone()),
                )
                .with_hint(format!("Invariant defined at {}:{} is statically false.", inv.span.file, inv.span.line)));
            }
            Some(true) => proven.push(true),
            None => proven.push(false),
        }
        let _ = &mut rel;
    }
    Ok(proven)
}

/// Extracts simple `field >= C` / `field > C` / `field <= C` / `field < C` integer bounds
/// from record invariants (used by `bind.rs` JSON Schema `minimum`/`maximum` and `fuzzer.rs`).
pub fn extract_record_field_bounds(invariants: &[Contract]) -> HashMap<String, IntRange> {
    let mut env = HashMap::new();
    for inv in invariants {
        narrow_env(&inv.expr, true, &mut env);
    }
    env
}
