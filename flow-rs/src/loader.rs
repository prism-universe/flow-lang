//! Multi-file module loader for Flow (`import "path.fl"`, `import "path.fl" as alias`, and `import "std/*"`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::ast::*;
use crate::error::FlowError;
use crate::lexer::Lexer;
use crate::parser::Parser;
use crate::stdlib::std_module_names;

pub fn load_program(source: &str, filename: &str) -> Result<Program, FlowError> {
    let mut loaded: HashSet<PathBuf> = HashSet::new();
    let mut loaded_aliased: HashSet<(PathBuf, String)> = HashSet::new();
    let mut visiting: HashSet<PathBuf> = HashSet::new();
    let mut std_loaded: HashSet<String> = HashSet::new();

    if filename != "<input>" {
        if let Ok(canon) = fs::canonicalize(filename) {
            visiting.insert(canon);
        }
    }

    let tokens = Lexer::new(source, filename).tokenize()?;
    let entry_prog = Parser::new(tokens).parse()?;
    let resolved = resolve_items(
        &entry_prog,
        filename,
        &mut loaded,
        &mut loaded_aliased,
        &mut visiting,
        &mut std_loaded,
    )?;
    Ok(Program {
        items: resolved,
        span: entry_prog.span,
    })
}

fn resolve_dir(current_file: &str) -> PathBuf {
    if current_file == "<input>" {
        return std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    }
    let p = Path::new(current_file);
    let full = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    full.parent().map(|d| d.to_path_buf()).unwrap_or_else(|| PathBuf::from("."))
}

fn resolve_items(
    prog: &Program,
    current_file: &str,
    loaded: &mut HashSet<PathBuf>,
    loaded_aliased: &mut HashSet<(PathBuf, String)>,
    visiting: &mut HashSet<PathBuf>,
    std_loaded: &mut HashSet<String>,
) -> Result<Vec<TopItem>, FlowError> {
    let base_dir = resolve_dir(current_file);
    let mut out = Vec::new();
    let mut active_aliases: HashMap<String, String> = HashMap::new(); // alias -> prefix

    for item in &prog.items {
        match item {
            TopItem::Import(imp) => {
                if imp.path.starts_with("std/") {
                    if std_module_names(&imp.path).is_none() {
                        return Err(FlowError::new(
                            "ImportError",
                            "M001",
                            format!("Unknown standard library module: {:?}", imp.path),
                            Some(imp.span.clone()),
                        ));
                    }
                    if std_loaded.insert(imp.path.clone()) {
                        out.push(item.clone());
                    }
                    continue;
                }
                let raw_target = base_dir.join(&imp.path);
                let target = fs::canonicalize(&raw_target).map_err(|_| {
                    FlowError::new(
                        "ImportError",
                        "M001",
                        format!("Module not found: {:?}", imp.path),
                        Some(imp.span.clone()),
                    )
                    .with_hint(format!("Looked at {}.", raw_target.display()))
                })?;
                if visiting.contains(&target) {
                    return Err(FlowError::new(
                        "ImportError",
                        "M002",
                        format!("Circular import detected involving {:?}", imp.path),
                        Some(imp.span.clone()),
                    )
                    .with_hint("Break the import cycle between these modules."));
                }

                if let Some(ref alias) = imp.alias {
                    let prefix = format!("__mod_{}__", alias);
                    active_aliases.insert(alias.clone(), prefix.clone());
                    if loaded_aliased.contains(&(target.clone(), alias.clone())) {
                        continue;
                    }
                    visiting.insert(target.clone());
                    let res = (|| -> Result<Vec<TopItem>, FlowError> {
                        let mod_src = fs::read_to_string(&target).map_err(|e| {
                            FlowError::new("ImportError", "M001", format!("Failed reading {:?}: {}", imp.path, e), Some(imp.span.clone()))
                        })?;
                        let t_str = target.to_string_lossy().to_string();
                        let toks = Lexer::new(&mod_src, &t_str).tokenize()?;
                        let mod_prog = Parser::new(toks).parse()?;
                        resolve_items(&mod_prog, &t_str, loaded, loaded_aliased, visiting, std_loaded)
                    })();
                    visiting.remove(&target);
                    let sub_items = res?;
                    loaded_aliased.insert((target, alias.clone()));
                    out.extend(mangle_module_items(sub_items, &prefix));
                } else {
                    if loaded.contains(&target) {
                        continue;
                    }
                    visiting.insert(target.clone());
                    let res = (|| -> Result<Vec<TopItem>, FlowError> {
                        let mod_src = fs::read_to_string(&target).map_err(|e| {
                            FlowError::new("ImportError", "M001", format!("Failed reading {:?}: {}", imp.path, e), Some(imp.span.clone()))
                        })?;
                        let t_str = target.to_string_lossy().to_string();
                        let toks = Lexer::new(&mod_src, &t_str).tokenize()?;
                        let mod_prog = Parser::new(toks).parse()?;
                        resolve_items(&mod_prog, &t_str, loaded, loaded_aliased, visiting, std_loaded)
                    })();
                    visiting.remove(&target);
                    let sub_items = res?;
                    loaded.insert(target);
                    out.extend(sub_items);
                }
            }
            other => {
                let mut cloned = other.clone();
                if !active_aliases.is_empty() {
                    rewrite_item_aliases(&mut cloned, &active_aliases);
                }
                out.push(cloned);
            }
        }
    }
    Ok(out)
}

// ==================== Module Alias Hygiene & Rewriting ====================

fn mangle_module_items(mut items: Vec<TopItem>, prefix: &str) -> Vec<TopItem> {
    let mut val_map = HashMap::new();
    let mut type_map = HashMap::new();
    let mut var_map = HashMap::new();

    for it in &items {
        match it {
            TopItem::Fn(f) => {
                val_map.insert(f.name.clone(), format!("{}{}", prefix, f.name));
            }
            TopItem::ExternFn(e) => {
                val_map.insert(e.name.clone(), format!("{}{}", prefix, e.name));
            }
            TopItem::Let(l) => {
                val_map.insert(l.name.clone(), format!("{}{}", prefix, l.name));
            }
            TopItem::Type(t) => {
                type_map.insert(t.name.clone(), format!("{}{}", prefix, t.name));
            }
            TopItem::Enum(e) => {
                type_map.insert(e.name.clone(), format!("{}{}", prefix, e.name));
                for v in &e.variants {
                    if !matches!(v.name.as_str(), "Ok" | "Err") {
                        var_map.insert(v.name.clone(), format!("{}{}", prefix, v.name));
                    }
                }
            }
            _ => {}
        }
    }

    let empty_aliases = HashMap::new();
    for it in &mut items {
        match it {
            TopItem::Fn(f) => {
                if let Some(m) = val_map.get(&f.name) {
                    f.name = m.clone();
                }
                let mut scope = HashSet::new();
                for p in &mut f.params {
                    rw_type(&mut p.type_ann, &type_map);
                    scope.insert(p.name.clone());
                }
                if let Some(rt) = &mut f.ret_type {
                    rw_type(rt, &type_map);
                }
                let mut locals = vec![scope];
                for c in &mut f.contracts {
                    rw_expr(&mut c.expr, &val_map, &type_map, &var_map, &empty_aliases, &mut locals);
                }
                rw_block(&mut f.body, &val_map, &type_map, &var_map, &empty_aliases, &mut locals);
            }
            TopItem::ExternFn(e) => {
                if let Some(m) = val_map.get(&e.name) {
                    e.name = m.clone();
                }
                let mut scope = HashSet::new();
                for p in &mut e.params {
                    rw_type(&mut p.type_ann, &type_map);
                    scope.insert(p.name.clone());
                }
                rw_type(&mut e.ret_type, &type_map);
                let mut locals = vec![scope];
                for c in &mut e.contracts {
                    rw_expr(&mut c.expr, &val_map, &type_map, &var_map, &empty_aliases, &mut locals);
                }
            }
            TopItem::Type(t) => {
                if let Some(m) = type_map.get(&t.name) {
                    t.name = m.clone();
                }
                for fd in &mut t.fields {
                    rw_type(&mut fd.type_ann, &type_map);
                }
            }
            TopItem::Enum(e) => {
                if let Some(m) = type_map.get(&e.name) {
                    e.name = m.clone();
                }
                for v in &mut e.variants {
                    if let Some(m) = var_map.get(&v.name) {
                        v.name = m.clone();
                    }
                    if let Some(pt) = &mut v.payload_type {
                        rw_type(pt, &type_map);
                    }
                }
            }
            TopItem::Let(l) => {
                if let Some(m) = val_map.get(&l.name) {
                    l.name = m.clone();
                }
                if let Some(ta) = &mut l.type_ann {
                    rw_type(ta, &type_map);
                }
                let mut locals = Vec::new();
                rw_expr(&mut l.value, &val_map, &type_map, &var_map, &empty_aliases, &mut locals);
            }
            TopItem::Expr(e) => {
                let mut locals = Vec::new();
                rw_expr(e, &val_map, &type_map, &var_map, &empty_aliases, &mut locals);
            }
            TopItem::Test(t) => {
                let mut locals = Vec::new();
                rw_block(&mut t.body, &val_map, &type_map, &var_map, &empty_aliases, &mut locals);
            }
            TopItem::Import(_) => {}
        }
    }
    items
}

fn rewrite_item_aliases(item: &mut TopItem, aliases: &HashMap<String, String>) {
    let empty = HashMap::new();
    match item {
        TopItem::Fn(f) => {
            let mut scope = HashSet::new();
            for p in &f.params {
                scope.insert(p.name.clone());
            }
            let mut locals = vec![scope];
            for c in &mut f.contracts {
                rw_expr(&mut c.expr, &empty, &empty, &empty, aliases, &mut locals);
            }
            rw_block(&mut f.body, &empty, &empty, &empty, aliases, &mut locals);
        }
        TopItem::Let(l) => {
            let mut locals = Vec::new();
            rw_expr(&mut l.value, &empty, &empty, &empty, aliases, &mut locals);
        }
        TopItem::Expr(e) => {
            let mut locals = Vec::new();
            rw_expr(e, &empty, &empty, &empty, aliases, &mut locals);
        }
        TopItem::Test(t) => {
            let mut locals = Vec::new();
            rw_block(&mut t.body, &empty, &empty, &empty, aliases, &mut locals);
        }
        _ => {}
    }
}

fn rw_type(ty: &mut TypeNode, type_map: &HashMap<String, String>) {
    match ty {
        TypeNode::Named { name, args, .. } => {
            if let Some(m) = type_map.get(name) {
                *name = m.clone();
            }
            for a in args {
                rw_type(a, type_map);
            }
        }
        TypeNode::Fn { params, ret, .. } => {
            for p in params {
                rw_type(p, type_map);
            }
            rw_type(ret, type_map);
        }
    }
}

fn shadowed(name: &str, locals: &[HashSet<String>]) -> bool {
    locals.iter().rev().any(|s| s.contains(name))
}

fn rw_pattern(pat: &mut Pattern, var_map: &HashMap<String, String>, scope: &mut HashSet<String>) {
    match pat {
        Pattern::Ident { name, .. } => {
            scope.insert(name.clone());
        }
        Pattern::Variant { name, inner, .. } => {
            if let Some(m) = var_map.get(name) {
                *name = m.clone();
            }
            if let Some(sub) = inner.as_mut() {
                rw_pattern(sub, var_map, scope);
            }
        }
        _ => {}
    }
}

fn rw_block(
    block: &mut Block,
    val_map: &HashMap<String, String>,
    type_map: &HashMap<String, String>,
    var_map: &HashMap<String, String>,
    aliases: &HashMap<String, String>,
    locals: &mut Vec<HashSet<String>>,
) {
    locals.push(HashSet::new());
    for item in &mut block.items {
        match item {
            BlockItem::Let(l) => {
                if let Some(ta) = &mut l.type_ann {
                    rw_type(ta, type_map);
                }
                rw_expr(&mut l.value, val_map, type_map, var_map, aliases, locals);
                locals.last_mut().unwrap().insert(l.name.clone());
            }
            BlockItem::Assign { name, value, .. } => {
                if !shadowed(name, locals) {
                    if let Some(m) = val_map.get(name).or_else(|| var_map.get(name)) {
                        *name = m.clone();
                    }
                }
                rw_expr(value, val_map, type_map, var_map, aliases, locals);
            }
            BlockItem::Expr(e) => {
                rw_expr(e, val_map, type_map, var_map, aliases, locals);
            }
        }
    }
    locals.pop();
}

fn rw_expr(
    expr: &mut Expr,
    val_map: &HashMap<String, String>,
    type_map: &HashMap<String, String>,
    var_map: &HashMap<String, String>,
    aliases: &HashMap<String, String>,
    locals: &mut Vec<HashSet<String>>,
) {
    // Handle aliased module access: `alias.symbol` -> `__mod_alias__symbol`.
    if let Expr::Field { target, field, span } = expr {
        if let Expr::Ident { name, .. } = target.as_ref() {
            if !shadowed(name, locals) {
                if let Some(prefix) = aliases.get(name) {
                    *expr = Expr::Ident {
                        name: format!("{}{}", prefix, field),
                        span: span.clone(),
                    };
                    return;
                }
            }
        }
    }

    match expr {
        Expr::Ident { name, .. } => {
            if !shadowed(name, locals) {
                if let Some(m) = val_map.get(name).or_else(|| var_map.get(name)) {
                    *name = m.clone();
                }
            }
        }
        Expr::Call { callee, args, .. } => {
            rw_expr(callee, val_map, type_map, var_map, aliases, locals);
            for a in args {
                rw_expr(a, val_map, type_map, var_map, aliases, locals);
            }
        }
        Expr::Pipe { left, target, .. } => {
            rw_expr(left, val_map, type_map, var_map, aliases, locals);
            rw_expr(target, val_map, type_map, var_map, aliases, locals);
        }
        Expr::Binary { left, right, .. } => {
            rw_expr(left, val_map, type_map, var_map, aliases, locals);
            rw_expr(right, val_map, type_map, var_map, aliases, locals);
        }
        Expr::Unary { operand, .. } | Expr::Try { expr: operand, .. } | Expr::Field { target: operand, .. } => {
            rw_expr(operand, val_map, type_map, var_map, aliases, locals);
        }
        Expr::Index { target, index, .. } => {
            rw_expr(target, val_map, type_map, var_map, aliases, locals);
            rw_expr(index, val_map, type_map, var_map, aliases, locals);
        }
        Expr::List { elements, .. } => {
            for el in elements {
                rw_expr(el, val_map, type_map, var_map, aliases, locals);
            }
        }
        Expr::RecordLit { type_name, base, fields, .. } => {
            if let Some(m) = type_map.get(type_name) {
                *type_name = m.clone();
            }
            if let Some(b) = base {
                rw_expr(b, val_map, type_map, var_map, aliases, locals);
            }
            for f in fields {
                rw_expr(&mut f.value, val_map, type_map, var_map, aliases, locals);
            }
        }
        Expr::For { var, iter, body, .. } => {
            rw_expr(iter, val_map, type_map, var_map, aliases, locals);
            locals.push(HashSet::new());
            locals.last_mut().unwrap().insert(var.clone());
            rw_block(body, val_map, type_map, var_map, aliases, locals);
            locals.pop();
        }
        Expr::Loop { max_iters, body, else_branch, .. } => {
            rw_expr(max_iters, val_map, type_map, var_map, aliases, locals);
            rw_block(body, val_map, type_map, var_map, aliases, locals);
            if let Some(eb) = else_branch {
                rw_block(eb, val_map, type_map, var_map, aliases, locals);
            }
        }
        Expr::Sandbox { options, body, .. } => {
            for (_, v) in options {
                rw_expr(v, val_map, type_map, var_map, aliases, locals);
            }
            rw_block(body, val_map, type_map, var_map, aliases, locals);
        }
        Expr::DryRun { body, .. } => {
            rw_block(body, val_map, type_map, var_map, aliases, locals);
        }
        Expr::Break { value: Some(v), .. } => {
            rw_expr(v, val_map, type_map, var_map, aliases, locals);
        }
        Expr::Block(b) => rw_block(b, val_map, type_map, var_map, aliases, locals),
        Expr::If { cond, then_block, else_branch, .. } => {
            rw_expr(cond, val_map, type_map, var_map, aliases, locals);
            rw_block(then_block, val_map, type_map, var_map, aliases, locals);
            match else_branch {
                Some(ElseBranch::Block(b)) => rw_block(b, val_map, type_map, var_map, aliases, locals),
                Some(ElseBranch::If(e)) => rw_expr(e, val_map, type_map, var_map, aliases, locals),
                None => {}
            }
        }
        Expr::Match { subject, arms, .. } => {
            rw_expr(subject, val_map, type_map, var_map, aliases, locals);
            for arm in arms {
                locals.push(HashSet::new());
                rw_pattern(&mut arm.pattern, var_map, locals.last_mut().unwrap());
                match &mut arm.body {
                    ArmBody::Block(b) => rw_block(b, val_map, type_map, var_map, aliases, locals),
                    ArmBody::Expr(e) => rw_expr(e, val_map, type_map, var_map, aliases, locals),
                }
                locals.pop();
            }
        }
        Expr::Lambda { params, body, .. } => {
            let mut scope = HashSet::new();
            for p in params {
                if let Some(ta) = &mut p.type_ann {
                    rw_type(ta, type_map);
                }
                scope.insert(p.name.clone());
            }
            locals.push(scope);
            match body.as_mut() {
                ArmBody::Block(b) => rw_block(b, val_map, type_map, var_map, aliases, locals),
                ArmBody::Expr(e) => rw_expr(e, val_map, type_map, var_map, aliases, locals),
            }
            locals.pop();
        }
        _ => {}
    }
}
