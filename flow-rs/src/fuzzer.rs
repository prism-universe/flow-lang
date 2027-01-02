//! Contract-driven deterministic fuzzer, automatic counterexample shrinker,
//! and verified witness finder for `C002` / `R001` failures.
//!
//! Zero external crates. All candidate executions run inside `CapabilityPolicy::deny_all()`
//! with a strict fuel budget so witness/fuzz probes can never hang or touch the OS.

use std::collections::HashMap;
use std::io;

use crate::ast::{Expr, FnDecl, Program, TopItem};
use crate::capabilities::CapabilityPolicy;
use crate::checker::TypeChecker;
use crate::compiler::BytecodeCompiler;
use crate::effects::infer_effects;
use crate::error::SourceSpan;
use crate::types::FlowType;
use crate::vm::{FlowVM, Value};

/// Deterministic SplitMix64 PRNG (zero external dependencies).
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9e37_79b9_7f4a_7c15))
    }

    fn next_u64(&mut self) -> u64 {
        let mut z = self.0;
        self.0 = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range_i64(&mut self, lo: i64, hi: i64) -> i64 {
        if lo >= hi {
            return lo;
        }
        let span = (hi as i128 - lo as i128 + 1) as u128;
        let r = (self.next_u64() as u128) % span;
        (lo as i128 + r as i128) as i64
    }

    fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

#[derive(Debug, Clone)]
pub struct ParamHint {
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub not_zero: bool,
}

impl Default for ParamHint {
    fn default() -> Self {
        Self { min: None, max: None, not_zero: false }
    }
}

#[derive(Debug, Clone)]
pub struct FuzzFailure {
    pub fn_name: String,
    pub args: Vec<Value>,
    pub error_code: String,
    pub error_message: String,
    pub regression_test: String,
}

fn extract_require_hints(fn_decl: &FnDecl) -> HashMap<String, ParamHint> {
    let mut hints: HashMap<String, ParamHint> = HashMap::new();
    for c in &fn_decl.contracts {
        if c.kind == "require" {
            collect_hints(&c.expr, &mut hints);
        }
    }
    hints
}

fn collect_hints(expr: &Expr, hints: &mut HashMap<String, ParamHint>) {
    match expr {
        Expr::Binary { op, left, right, .. } if op == "&&" => {
            collect_hints(left, hints);
            collect_hints(right, hints);
        }
        Expr::Binary { op, left, right, .. } => {
            let (name, val, flip) = match (left.as_ref(), right.as_ref()) {
                (Expr::Ident { name, .. }, Expr::Int { value: n, .. }) => (name, *n, false),
                (Expr::Int { value: n, .. }, Expr::Ident { name, .. }) => (name, *n, true),
                _ => return,
            };
            let h = hints.entry(name.clone()).or_default();
            match (op.as_str(), flip) {
                (">", false) | ("<", true) => {
                    if let Some(lo) = val.checked_add(1) {
                        h.min = Some(h.min.map_or(lo, |cur| cur.max(lo)));
                    }
                }
                (">=", false) | ("<=", true) => {
                    h.min = Some(h.min.map_or(val, |cur| cur.max(val)));
                }
                ("<", false) | (">", true) => {
                    if let Some(hi) = val.checked_sub(1) {
                        h.max = Some(h.max.map_or(hi, |cur| cur.min(hi)));
                    }
                }
                ("<=", false) | (">=", true) => {
                    h.max = Some(h.max.map_or(val, |cur| cur.min(val)));
                }
                ("==", _) => {
                    h.min = Some(val);
                    h.max = Some(val);
                }
                ("!=", _) if val == 0 => {
                    h.not_zero = true;
                }
                _ => {}
            }
        }
        _ => {}
    }
}

fn gen_value(ty: &FlowType, hint: Option<&ParamHint>, rng: &mut Rng, depth: usize) -> Option<Value> {
    if depth > 4 {
        return None;
    }
    match ty {
        FlowType::Int => {
            let lo = hint.and_then(|h| h.min).unwrap_or(-100);
            let hi = hint.and_then(|h| h.max).unwrap_or(100);
            let mut v = rng.range_i64(lo.min(hi), lo.max(hi));
            if hint.map_or(false, |h| h.not_zero) && v == 0 {
                v = if hi >= 1 { 1 } else { -1 };
            }
            Some(Value::Int(v))
        }
        FlowType::Float => {
            let n = rng.range_i64(-1000, 1000) as f64 / 10.0;
            Some(Value::Float(n))
        }
        FlowType::Bool => Some(Value::Bool(rng.gen_bool())),
        FlowType::Str => {
            let len = rng.range_i64(0, 10) as usize;
            let chars = b"abcdef012345_- ";
            let s: String = (0..len)
                .map(|_| chars[(rng.next_u64() as usize) % chars.len()] as char)
                .collect();
            Some(Value::Str(s))
        }
        FlowType::Unit => Some(Value::Unit),
        FlowType::List(elem) => {
            let len = rng.range_i64(0, 6) as usize;
            let mut xs = Vec::with_capacity(len);
            for _ in 0..len {
                xs.push(gen_value(elem, None, rng, depth + 1)?);
            }
            Some(Value::List(xs))
        }
        _ => None,
    }
}

fn boundary_candidates(ty: &FlowType, hint: Option<&ParamHint>) -> Vec<Value> {
    match ty {
        FlowType::Int => {
            // Try readable small boundaries before extreme i64::MAX/i64::MIN so counterexamples stay intuitive.
            let mut vals = vec![0i64, 1, -1, 2, -2, 10, -10, 100, -100];
            if let Some(h) = hint {
                if let Some(lo) = h.min {
                    vals.insert(0, lo);
                    if let Some(p) = lo.checked_add(1) { vals.insert(1, p); }
                }
                if let Some(hi) = h.max {
                    vals.insert(0, hi);
                    if let Some(m) = hi.checked_sub(1) { vals.insert(1, m); }
                }
            }
            vals.push(i64::MAX);
            vals.push(i64::MIN);
            let mut deduped = Vec::with_capacity(vals.len());
            for v in vals {
                if !deduped.contains(&v) {
                    deduped.push(v);
                }
            }
            deduped.into_iter().map(Value::Int).collect()
        }
        FlowType::Float => vec![
            Value::Float(0.0),
            Value::Float(1.0),
            Value::Float(-1.0),
            Value::Float(0.5),
            Value::Float(-100.0),
            Value::Float(100.0),
        ],
        FlowType::Bool => vec![Value::Bool(false), Value::Bool(true)],
        FlowType::Str => vec![
            Value::Str(String::new()),
            Value::Str("a".to_string()),
            Value::Str("flow".to_string()),
        ],
        FlowType::Unit => vec![Value::Unit],
        FlowType::List(elem) => {
            let mut out = vec![Value::List(vec![])];
            if let Some(first) = boundary_candidates(elem, None).into_iter().next() {
                out.push(Value::List(vec![first]));
            }
            out
        }
        _ => Vec::new(),
    }
}

fn format_arg_literal(v: &Value) -> String {
    match v {
        Value::Int(i) => i.to_string(),
        Value::Float(f) => {
            let s = f.to_string();
            if s.contains('.') || s.contains('e') || s.contains('E') { s } else { format!("{}.0", s) }
        }
        Value::Bool(b) => b.to_string(),
        Value::Str(s) => format!("{:?}", s),
        Value::Unit => "()".to_string(),
        Value::List(xs) => {
            let parts: Vec<String> = xs.iter().map(format_arg_literal).collect();
            format!("[{}]", parts.join(", "))
        }
        _ => v.format_flow(),
    }
}

fn build_regression_test(fn_name: &str, args: &[Value], code: &str) -> String {
    let call_args: Vec<String> = args.iter().map(format_arg_literal).collect();
    format!(
        "test \"{}_regression_{}\" {{\n  let _ = {}({})\n}}",
        fn_name,
        code.to_lowercase(),
        fn_name,
        call_args.join(", ")
    )
}

fn is_fuzzable_type(ty: &FlowType) -> bool {
    match ty {
        FlowType::Int | FlowType::Float | FlowType::Bool | FlowType::Str | FlowType::Unit => true,
        FlowType::List(inner) => is_fuzzable_type(inner),
        _ => false,
    }
}

fn shrink_value(v: &Value) -> Vec<Value> {
    match v {
        Value::Int(n) => {
            if *n == 0 {
                return Vec::new();
            }
            let mut cands = vec![Value::Int(0)];
            let half = *n / 2;
            if half != *n && half != 0 {
                cands.push(Value::Int(half));
            }
            let step = if *n > 0 { n.saturating_sub(1) } else { n.saturating_add(1) };
            if step != *n && step != half && step != 0 {
                cands.push(Value::Int(step));
            }
            cands
        }
        Value::Float(f) => {
            if *f == 0.0 {
                return Vec::new();
            }
            let mut cands = vec![Value::Float(0.0)];
            let trunc = f.trunc();
            if trunc != *f && trunc != 0.0 {
                cands.push(Value::Float(trunc));
            }
            let half = *f / 2.0;
            if half != *f && half != 0.0 {
                cands.push(Value::Float(half));
            }
            cands
        }
        Value::Str(s) => {
            if s.is_empty() {
                return Vec::new();
            }
            let chars: Vec<char> = s.chars().collect();
            let mut cands = vec![Value::Str(String::new())];
            if chars.len() > 1 {
                cands.push(Value::Str(chars[..chars.len() / 2].iter().collect()));
                cands.push(Value::Str(chars[..chars.len() - 1].iter().collect()));
                cands.push(Value::Str(chars[1..].iter().collect()));
            }
            cands
        }
        Value::List(xs) => {
            if xs.is_empty() {
                return Vec::new();
            }
            let mut cands = vec![Value::List(Vec::new())];
            if xs.len() > 1 {
                cands.push(Value::List(xs[..xs.len() / 2].to_vec()));
                cands.push(Value::List(xs[..xs.len() - 1].to_vec()));
            }
            for (i, el) in xs.iter().enumerate() {
                for se in shrink_value(el) {
                    let mut copy = xs.clone();
                    copy[i] = se;
                    cands.push(Value::List(copy));
                }
            }
            cands
        }
        _ => Vec::new(),
    }
}

fn eval_fn_candidate(
    module: &crate::compiler::CompiledModule,
    result_tid: u16,
    rec_fields: &HashMap<String, HashMap<String, FlowType>>,
    fn_slot: usize,
    args: Vec<Value>,
    span: &SourceSpan,
) -> Result<(), (String, String)> {
    let mut sink = io::sink();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut sink);
    vm.result_type_id = result_tid;
    vm.record_fields = rec_fields.clone();
    vm.set_max_steps(50_000);
    if vm.run(module).is_err() {
        return Ok(());
    }
    let Some(callee) = vm.get_global(fn_slot).cloned() else {
        return Ok(());
    };
    match vm.call_value(callee, args, span) {
        Ok(_) => Ok(()),
        Err(err) => {
            // C001 means the generated input violated `require` — not a bug in the function.
            if err.code == "C001" || err.code == "R007" {
                Ok(())
            } else if matches!(err.code, "C002" | "C004" | "R001" | "R002") {
                Err((err.code.to_string(), err.message))
            } else {
                Ok(())
            }
        }
    }
}

fn shrink_failure(
    module: &crate::compiler::CompiledModule,
    result_tid: u16,
    rec_fields: &HashMap<String, HashMap<String, FlowType>>,
    fn_slot: usize,
    mut best_args: Vec<Value>,
    mut best_err: (String, String),
    span: &SourceSpan,
) -> (Vec<Value>, String, String) {
    // Phase 1: Exact binary search on Int parameters toward 0 (finds exact boundaries like i64::MAX / 2 + 1!).
    for i in 0..best_args.len() {
        if let Value::Int(bad) = best_args[i] {
            if bad == 0 {
                continue;
            }
            let mut trial_zero = best_args.clone();
            trial_zero[i] = Value::Int(0);
            if let Err(err) = eval_fn_candidate(module, result_tid, rec_fields, fn_slot, trial_zero.clone(), span) {
                if err.0 == best_err.0 {
                    best_args = trial_zero;
                    best_err = err;
                    continue;
                }
            }
            let mut good: i128 = 0;
            let mut cur_bad: i128 = bad as i128;
            // Invariant: `good` does NOT reproduce `best_err.0`, `cur_bad` DOES.
            for _ in 0..66 {
                let diff = if cur_bad > good { cur_bad - good } else { good - cur_bad };
                if diff <= 1 {
                    break;
                }
                let mid = good + (cur_bad - good) / 2;
                let mut trial = best_args.clone();
                trial[i] = Value::Int(mid as i64);
                match eval_fn_candidate(module, result_tid, rec_fields, fn_slot, trial.clone(), span) {
                    Err(err) if err.0 == best_err.0 => {
                        cur_bad = mid;
                        best_args = trial;
                        best_err = err;
                    }
                    _ => {
                        good = mid;
                    }
                }
            }
        }
    }

    // Phase 2: Generic structural shrinking for Float, String, List, and remaining interactions.
    for _ in 0..32 {
        let mut improved = false;
        for i in 0..best_args.len() {
            if matches!(best_args[i], Value::Int(_)) {
                continue;
            }
            for cand in shrink_value(&best_args[i]) {
                let mut trial = best_args.clone();
                trial[i] = cand;
                if let Err(err) = eval_fn_candidate(module, result_tid, rec_fields, fn_slot, trial.clone(), span) {
                    if err.0 == best_err.0 {
                        best_args = trial;
                        best_err = err;
                        improved = true;
                        break;
                    }
                }
            }
            if improved {
                break;
            }
        }
        if !improved {
            break;
        }
    }
    (best_args, best_err.0, best_err.1)
}

fn compute_result_tid(checker: &TypeChecker) -> u16 {
    let mut names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    names.sort();
    names.dedup();
    names.iter().position(|n| n == "Result").unwrap_or(0) as u16
}

fn fuzz_single_fn(
    f: &FnDecl,
    param_types: &[FlowType],
    module: &crate::compiler::CompiledModule,
    result_tid: u16,
    rec_fields: &HashMap<String, HashMap<String, FlowType>>,
    iters: usize,
    seed: u64,
    span: &SourceSpan,
) -> Option<FuzzFailure> {
    if !param_types.iter().all(is_fuzzable_type) || param_types.is_empty() {
        return None;
    }
    let fn_slot = module.global_names.iter().position(|n| n == &f.name)?;
    let hints = extract_require_hints(f);
    let mut rng = Rng::new(seed);

    // 1. Boundary pass (catches i64::MAX, i64::MIN, 0, -1, empty strings/lists immediately!).
    let per_param_bounds: Vec<Vec<Value>> = f
        .params
        .iter()
        .zip(param_types.iter())
        .map(|(p, t)| boundary_candidates(t, hints.get(&p.name)))
        .collect();

    let max_bounds = 24usize;
    for b in 0..max_bounds {
        let trial: Vec<Value> = per_param_bounds
            .iter()
            .enumerate()
            .filter_map(|(idx, vals)| {
                if vals.is_empty() {
                    None
                } else {
                    Some(vals[(b + idx) % vals.len()].clone())
                }
            })
            .collect();
        if trial.len() != param_types.len() {
            break;
        }
        if let Err(err) = eval_fn_candidate(module, result_tid, rec_fields, fn_slot, trial.clone(), span) {
            let (min_args, code, msg) = shrink_failure(module, result_tid, rec_fields, fn_slot, trial, err, span);
            let reg = build_regression_test(&f.name, &min_args, &code);
            return Some(FuzzFailure { fn_name: f.name.clone(), args: min_args, error_code: code, error_message: msg, regression_test: reg });
        }
    }

    // 2. Deterministic random fuzz pass guided by `require` IntRange hints.
    for _ in 0..iters {
        let mut trial = Vec::with_capacity(param_types.len());
        let mut ok = true;
        for (p, ty) in f.params.iter().zip(param_types.iter()) {
            match gen_value(ty, hints.get(&p.name), &mut rng, 0) {
                Some(v) => trial.push(v),
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            break;
        }
        if let Err(err) = eval_fn_candidate(module, result_tid, rec_fields, fn_slot, trial.clone(), span) {
            let (min_args, code, msg) = shrink_failure(module, result_tid, rec_fields, fn_slot, trial, err, span);
            let reg = build_regression_test(&f.name, &min_args, &code);
            return Some(FuzzFailure { fn_name: f.name.clone(), args: min_args, error_code: code, error_message: msg, regression_test: reg });
        }
    }
    None
}

/// Fuzzes every pure function with an `ensure` clause and returns minimal shrunken failures.
pub fn fuzz_program(
    program: &Program,
    checker: &TypeChecker,
    iters: usize,
    seed: u64,
) -> (usize, Vec<FuzzFailure>) {
    let effs = infer_effects(program);
    let result_tid = compute_result_tid(checker);
    let rec_fields = checker.record_fields.clone();
    let module = BytecodeCompiler::new(checker.variant_infos.clone(), checker.record_fields.clone())
        .with_proofs(&checker.contract_proofs)
        .compile(program);
    let span = SourceSpan { file: "<fuzz>".to_string(), line: 1, col: 1, end_line: 1, end_col: 1 };

    let mut tested = 0usize;
    let mut failures = Vec::new();
    for item in &program.items {
        if let TopItem::Fn(f) = item {
            let has_ensure = f.contracts.iter().any(|c| c.kind == "ensure");
            let is_pure = effs.get(&f.name).map_or(false, |e| e.is_empty());
            if !has_ensure || !is_pure {
                continue;
            }
            if let Some((ptypes, _)) = checker.fn_sigs.get(&f.name) {
                tested += 1;
                if let Some(fail) = fuzz_single_fn(f, ptypes, &module, result_tid, &rec_fields, iters, seed, &span) {
                    failures.push(fail);
                }
            }
        }
    }
    (tested, failures)
}

/// Finds verified counterexample witnesses only for pure functions with unproven (`runtime`) `ensure` clauses.
pub fn find_counterexamples(program: &Program, checker: &TypeChecker, per_fn_iters: usize) -> Vec<FuzzFailure> {
    let effs = infer_effects(program);
    let result_tid = compute_result_tid(checker);
    let rec_fields = checker.record_fields.clone();
    let module = BytecodeCompiler::new(checker.variant_infos.clone(), checker.record_fields.clone())
        .with_proofs(&checker.contract_proofs)
        .compile(program);
    let span = SourceSpan { file: "<witness>".to_string(), line: 1, col: 1, end_line: 1, end_col: 1 };

    let mut out = Vec::new();
    for item in &program.items {
        if let TopItem::Fn(f) = item {
            let has_runtime_ensure = checker
                .contract_proofs
                .iter()
                .any(|p| p.fn_name == f.name && p.kind == "ensure" && p.status == "runtime");
            let is_pure = effs.get(&f.name).map_or(false, |e| e.is_empty());
            if !has_runtime_ensure || !is_pure {
                continue;
            }
            if let Some((ptypes, _)) = checker.fn_sigs.get(&f.name) {
                if let Some(fail) = fuzz_single_fn(f, ptypes, &module, result_tid, &rec_fields, per_fn_iters, 42, &span) {
                    out.push(fail);
                }
            }
        }
    }
    out
}

pub fn format_failure_call(f: &FuzzFailure) -> String {
    let parts: Vec<String> = f.args.iter().map(format_arg_literal).collect();
    format!("{}({})", f.fn_name, parts.join(", "))
}

/// Complexity fuzzing report: tracks peak deterministic VM fuel consumed across valid fuzz inputs.
#[derive(Debug, Clone)]
pub struct FuelWorstCase {
    pub fn_name: String,
    pub max_fuel: u64,
    pub call: String,
}

/// Runs contract-guided fuzzing and records worst-case deterministic fuel usage per pure function.
pub fn fuzz_program_fuel_report(
    program: &Program,
    checker: &TypeChecker,
    iters: usize,
    seed: u64,
) -> (Vec<FuelWorstCase>, Vec<FuzzFailure>) {
    let effs = infer_effects(program);
    let result_tid = compute_result_tid(checker);
    let rec_fields = checker.record_fields.clone();
    let module = BytecodeCompiler::new(checker.variant_infos.clone(), checker.record_fields.clone())
        .with_proofs(&checker.contract_proofs)
        .with_proven_record_invariants(&checker.proven_record_invariants)
        .compile(program);
    let span = SourceSpan { file: "<fuzz>".to_string(), line: 1, col: 1, end_line: 1, end_col: 1 };

    let mut worst = Vec::new();
    let mut failures = Vec::new();
    let mut rng = Rng::new(seed);
    for item in &program.items {
        let TopItem::Fn(f) = item else { continue };
        let has_ensure = f.contracts.iter().any(|c| c.kind == "ensure");
        let is_pure = effs.get(&f.name).map_or(false, |e| e.is_empty());
        if !has_ensure || !is_pure {
            continue;
        }
        let Some((ptypes, _)) = checker.fn_sigs.get(&f.name) else { continue };
        let Some(fn_slot) = module.global_names.iter().position(|n| n == &f.name) else { continue };
        let hints = extract_require_hints(f);
        let mut best_fuel = 0u64;
        let mut best_args: Option<Vec<Value>> = None;
        let mut fn_fail: Option<FuzzFailure> = None;
        for _ in 0..iters {
            let mut args = Vec::with_capacity(ptypes.len());
            for (p, ty) in f.params.iter().zip(ptypes.iter()) {
                let Some(v) = gen_value(ty, hints.get(&p.name), &mut rng, 0) else {
                    args.clear();
                    break;
                };
                args.push(v);
            }
            if args.len() != ptypes.len() {
                continue;
            }
            let mut sink = io::sink();
            let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut sink);
            vm.result_type_id = result_tid;
            vm.record_fields = rec_fields.clone();
            vm.set_max_steps(200_000);
            if vm.run(&module).is_err() {
                continue;
            }
            let Some(callee) = vm.get_global(fn_slot).cloned() else {
                continue;
            };
            let before_steps = vm.steps_executed;
            let res = vm.call_value(callee, args.clone(), &span);
            let used = vm.steps_executed.saturating_sub(before_steps);
            if used > best_fuel {
                best_fuel = used;
                best_args = Some(args.clone());
            }
            if let Err(err) = res {
                if matches!(err.code, "C002" | "C004" | "R001" | "R007") && fn_fail.is_none() {
                    let call_parts: Vec<String> = args.iter().map(format_arg_literal).collect();
                    fn_fail = Some(FuzzFailure {
                        fn_name: f.name.clone(),
                        args,
                        error_code: err.code.to_string(),
                        error_message: err.message.clone(),
                        regression_test: format!(
                            "test \"fuzz regression {}\" {{\n  let _ = {}({})\n}}",
                            f.name,
                            f.name,
                            call_parts.join(", ")
                        ),
                    });
                }
            }
        }
        if let Some(ba) = best_args {
            let parts: Vec<String> = ba.iter().map(format_arg_literal).collect();
            worst.push(FuelWorstCase {
                fn_name: f.name.clone(),
                max_fuel: best_fuel,
                call: format!("{}({})", f.name, parts.join(", ")),
            });
        }
        if let Some(fl) = fn_fail {
            failures.push(fl);
        }
    }
    (worst, failures)
}
