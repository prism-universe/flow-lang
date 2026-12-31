//! Canonical AST formatter for Flow (`flow fmt`).

use crate::ast::*;

pub fn format_program(prog: &Program) -> String {
    let mut out = Vec::new();
    for item in &prog.items {
        out.push(fmt_top_item(item));
    }
    if out.is_empty() {
        String::new()
    } else {
        format!("{}\n", out.join("\n\n"))
    }
}

fn fmt_top_item(item: &TopItem) -> String {
    match item {
        TopItem::Import(i) => match &i.alias {
            Some(a) => format!("import {} as {}", fmt_str(&i.path), a),
            None => format!("import {}", fmt_str(&i.path)),
        },
        TopItem::Type(t) => {
            if t.fields.is_empty() {
                format!("type {} {{}}", t.name)
            } else {
                let fs: Vec<String> = t
                    .fields
                    .iter()
                    .map(|f| format!("  {}: {}", f.name, fmt_type(&f.type_ann)))
                    .collect();
                format!("type {} {{\n{}\n}}", t.name, fs.join("\n"))
            }
        }
        TopItem::Enum(e) => {
            let tp = if e.type_params.is_empty() {
                String::new()
            } else {
                format!("<{}>", e.type_params.join(", "))
            };
            let vs: Vec<String> = e
                .variants
                .iter()
                .map(|v| match &v.payload_type {
                    Some(pt) => format!("  {}({})", v.name, fmt_type(pt)),
                    None => format!("  {}", v.name),
                })
                .collect();
            format!("enum {}{} {{\n{}\n}}", e.name, tp, vs.join("\n"))
        }
        TopItem::ExternFn(ext) => {
            let bind = match &ext.binding {
                Some(b) => format!(" {}", fmt_str(b)),
                None => String::new(),
            };
            let ps: Vec<String> = ext.params.iter().map(|p| format!("{}: {}", p.name, fmt_type(&p.type_ann))).collect();
            let mut s = format!("extern{} fn {}({}) -> {}", bind, ext.name, ps.join(", "), fmt_type(&ext.ret_type));
            for c in &ext.contracts {
                s.push_str(&format!("\n  {} {}", c.kind, fmt_expr(&c.expr, 1)));
            }
            s
        }
        TopItem::Fn(f) => {
            let ps: Vec<String> = f.params.iter().map(|p| format!("{}: {}", p.name, fmt_type(&p.type_ann))).collect();
            let ret = match &f.ret_type {
                Some(rt) => format!(" -> {}", fmt_type(rt)),
                None => String::new(),
            };
            let mut s = format!("fn {}({}){}", f.name, ps.join(", "), ret);
            for c in &f.contracts {
                s.push_str(&format!("\n  {} {}", c.kind, fmt_expr(&c.expr, 1)));
            }
            if f.contracts.is_empty() {
                s.push(' ');
            } else {
                s.push('\n');
            }
            s.push_str(&fmt_block(&f.body, 0));
            s
        }
        TopItem::Test(t) => format!("test {} {}", fmt_str(&t.name), fmt_block(&t.body, 0)),
        TopItem::Let(l) => fmt_let(l, 0),
        TopItem::Expr(e) => fmt_expr(e, 0),
    }
}

fn fmt_let(l: &LetDecl, indent: usize) -> String {
    let ann = match &l.type_ann {
        Some(t) => format!(": {}", fmt_type(t)),
        None => String::new(),
    };
    format!("let {}{} = {}", l.name, ann, fmt_expr(&l.value, indent))
}

fn fmt_type(ty: &TypeNode) -> String {
    match ty {
        TypeNode::Named { name, args, .. } => {
            if args.is_empty() {
                name.clone()
            } else {
                let ps: Vec<String> = args.iter().map(fmt_type).collect();
                format!("{}<{}>", name, ps.join(", "))
            }
        }
        TypeNode::Fn { params, ret, .. } => {
            let ps: Vec<String> = params.iter().map(fmt_type).collect();
            format!("({}) -> {}", ps.join(", "), fmt_type(ret))
        }
    }
}

fn fmt_block(b: &Block, indent: usize) -> String {
    if b.items.is_empty() {
        return "{}".to_string();
    }
    let inner_pad = "  ".repeat(indent + 1);
    let close_pad = "  ".repeat(indent);
    let lines: Vec<String> = b
        .items
        .iter()
        .map(|it| match it {
            BlockItem::Let(l) => format!("{}{}", inner_pad, fmt_let(l, indent + 1)),
            BlockItem::Expr(e) => format!("{}{}", inner_pad, fmt_expr(e, indent + 1)),
        })
        .collect();
    format!("{{\n{}\n{}}}", lines.join("\n"), close_pad)
}

fn fmt_expr(expr: &Expr, indent: usize) -> String {
    match expr {
        Expr::Int { value, .. } => value.to_string(),
        Expr::Float { value, .. } => {
            if value.fract() == 0.0 && value.is_finite() {
                format!("{:.1}", value)
            } else {
                value.to_string()
            }
        }
        Expr::Str { value, .. } => fmt_str(value),
        Expr::Bool { value, .. } => if *value { "true" } else { "false" }.to_string(),
        Expr::Unit { .. } => "()".to_string(),
        Expr::Ident { name, .. } => name.clone(),
        Expr::List { elements, .. } => {
            let ps: Vec<String> = elements.iter().map(|e| fmt_expr(e, indent)).collect();
            format!("[{}]", ps.join(", "))
        }
        Expr::RecordLit { type_name, fields, .. } => {
            if fields.is_empty() {
                format!("{} {{}}", type_name)
            } else {
                let ps: Vec<String> = fields.iter().map(|f| format!("{}: {}", f.name, fmt_expr(&f.value, indent))).collect();
                format!("{} {{ {} }}", type_name, ps.join(", "))
            }
        }
        Expr::Unary { op, operand, .. } => format!("{}{}", op, fmt_expr(operand, indent)),
        Expr::Binary { op, left, right, .. } => format!("{} {} {}", fmt_expr(left, indent), op, fmt_expr(right, indent)),
        Expr::Pipe { left, target, .. } => format!("{} |> {}", fmt_expr(left, indent), fmt_expr(target, indent)),
        Expr::Call { callee, args, .. } => {
            let ps: Vec<String> = args.iter().map(|a| fmt_expr(a, indent)).collect();
            format!("{}({})", fmt_expr(callee, indent), ps.join(", "))
        }
        Expr::Index { target, index, .. } => format!("{}[{}]", fmt_expr(target, indent), fmt_expr(index, indent)),
        Expr::Field { target, field, .. } => format!("{}.{}", fmt_expr(target, indent), field),
        Expr::Try { expr, .. } => format!("{}?", fmt_expr(expr, indent)),
        Expr::If { cond, then_block, else_branch, .. } => {
            let mut s = format!("if {} {}", fmt_expr(cond, indent), fmt_block(then_block, indent));
            if let Some(eb) = else_branch {
                s.push_str(" else ");
                match eb {
                    ElseBranch::Block(b) => s.push_str(&fmt_block(b, indent)),
                    ElseBranch::If(e) => s.push_str(&fmt_expr(e, indent)),
                }
            }
            s
        }
        Expr::Match { subject, arms, .. } => {
            let apad = "  ".repeat(indent + 1);
            let cpad = "  ".repeat(indent);
            let lines: Vec<String> = arms
                .iter()
                .map(|a| {
                    let b = match &a.body {
                        ArmBody::Block(blk) => fmt_block(blk, indent + 1),
                        ArmBody::Expr(e) => fmt_expr(e, indent + 1),
                    };
                    format!("{}{} => {}", apad, fmt_pat(&a.pattern), b)
                })
                .collect();
            format!("match {} {{\n{}\n{}}}", fmt_expr(subject, indent), lines.join("\n"), cpad)
        }
        Expr::Lambda { params, ret_type, body, .. } => {
            let ps: Vec<String> = params
                .iter()
                .map(|p| match &p.type_ann {
                    Some(t) => format!("{}: {}", p.name, fmt_type(t)),
                    None => p.name.clone(),
                })
                .collect();
            let rt = match ret_type {
                Some(t) => format!(" -> {}", fmt_type(t)),
                None => String::new(),
            };
            let b = match body.as_ref() {
                ArmBody::Block(blk) => fmt_block(blk, indent),
                ArmBody::Expr(e) => fmt_expr(e, indent),
            };
            format!("|{}|{} => {}", ps.join(", "), rt, b)
        }
        Expr::Block(b) => fmt_block(b, indent),
    }
}

fn fmt_pat(pat: &Pattern) -> String {
    match pat {
        Pattern::Wildcard { .. } => "_".to_string(),
        Pattern::Ident { name, .. } => name.clone(),
        Pattern::Literal { value, .. } => match value {
            LiteralValue::Int(i) => i.to_string(),
            LiteralValue::Float(f) => f.to_string(),
            LiteralValue::Str(s) => fmt_str(s),
            LiteralValue::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        },
        Pattern::Variant { name, inner, .. } => match inner {
            Some(i) => format!("{}({})", name, fmt_pat(i)),
            None => name.clone(),
        },
    }
}

fn fmt_str(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
