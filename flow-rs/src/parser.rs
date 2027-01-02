//! LL(1) recursive-descent and Pratt parser for Flow v0.5.

use crate::ast::*;
use crate::error::FlowError;
use crate::token::{Token, TokenKind};

const MAX_NESTING_DEPTH: usize = 32;

fn infix_bp(kind: TokenKind) -> Option<(u8, u8)> {
    match kind {
        TokenKind::PipeOp => Some((10, 11)),
        TokenKind::Or => Some((20, 21)),
        TokenKind::And => Some((30, 31)),
        TokenKind::Eq | TokenKind::Neq => Some((40, 40)),
        TokenKind::Lt | TokenKind::Lte | TokenKind::Gt | TokenKind::Gte => Some((50, 50)),
        TokenKind::Plus | TokenKind::Minus => Some((60, 61)),
        TokenKind::Star | TokenKind::Slash | TokenKind::Percent => Some((70, 71)),
        _ => None,
    }
}

fn is_comparison(kind: TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::Eq
            | TokenKind::Neq
            | TokenKind::Lt
            | TokenKind::Lte
            | TokenKind::Gt
            | TokenKind::Gte
    )
}

pub struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    paren_depth: usize,
    nesting_depth: usize,
    allow_record_lit: bool,
}

impl Parser {
    pub fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            paren_depth: 0,
            nesting_depth: 0,
            allow_record_lit: true,
        }
    }

    pub fn parse(mut self) -> Result<Program, FlowError> {
        let mut items = Vec::new();
        while !self.check(TokenKind::Eof) {
            if !items.is_empty() && !self.peek(0).has_newline_before {
                let tok = self.peek(0).clone();
                return Err(FlowError::new(
                    "ParseError",
                    "P001",
                    format!("Expected a newline before {:?}", tok.lexeme),
                    Some(tok.span),
                )
                .with_hint("Place each top-level declaration or statement on its own line."));
            }
            items.push(self.parse_top_item()?);
        }
        let span = if let (Some(first), Some(last)) = (items.first(), items.last()) {
            first.span().merge(last.span())
        } else {
            self.peek(0).span.clone()
        };
        Ok(Program { items, span })
    }

    fn peek(&self, offset: usize) -> &Token {
        self.tokens
            .get(self.pos + offset)
            .unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn prev(&self) -> &Token {
        &self.tokens[self.pos.saturating_sub(1)]
    }

    fn check(&self, kind: TokenKind) -> bool {
        self.peek(0).kind == kind
    }

    fn advance(&mut self) -> Token {
        let tok = self.peek(0).clone();
        if tok.kind != TokenKind::Eof {
            self.pos += 1;
        }
        tok
    }

    fn match_tok(&mut self, kind: TokenKind) -> Option<Token> {
        if self.check(kind) {
            Some(self.advance())
        } else {
            None
        }
    }

    fn expect(&mut self, kind: TokenKind, msg: &str, hint: Option<&str>) -> Result<Token, FlowError> {
        if self.check(kind) {
            return Ok(self.advance());
        }
        let tok = self.peek(0).clone();
        let found = if tok.kind == TokenKind::Eof {
            "end of file".to_string()
        } else {
            format!("{:?}", tok.lexeme)
        };
        let mut err = FlowError::new("ParseError", "P002", format!("{} (found {})", msg, found), Some(tok.span));
        if let Some(h) = hint {
            err = err.with_hint(h);
        }
        Err(err)
    }

    fn parse_top_item(&mut self) -> Result<TopItem, FlowError> {
        match self.peek(0).kind {
            TokenKind::Import => Ok(TopItem::Import(self.parse_import_decl()?)),
            TokenKind::Type => Ok(TopItem::Type(self.parse_type_decl()?)),
            TokenKind::Enum => Ok(TopItem::Enum(self.parse_enum_decl()?)),
            TokenKind::Extern => Ok(TopItem::ExternFn(self.parse_extern_fn_decl()?)),
            TokenKind::Fn => Ok(TopItem::Fn(self.parse_fn_decl()?)),
            TokenKind::Ident
                if matches!(self.peek(0).lexeme.as_str(), "pure" | "memo")
                    && (self.peek(1).kind == TokenKind::Fn
                        || (self.peek(1).kind == TokenKind::Ident
                            && matches!(self.peek(1).lexeme.as_str(), "pure" | "memo"))) =>
            {
                Ok(TopItem::Fn(self.parse_fn_decl()?))
            }
            TokenKind::Test => Ok(TopItem::Test(self.parse_test_decl()?)),
            TokenKind::Let => Ok(TopItem::Let(self.parse_let_decl()?)),
            _ => Ok(TopItem::Expr(self.parse_expr()?)),
        }
    }

    fn parse_import_decl(&mut self) -> Result<ImportDecl, FlowError> {
        let imp = self.expect(TokenKind::Import, "Expected 'import'", None)?;
        let path = self.expect(TokenKind::Str, "Expected module path string after 'import'", None)?;
        let (alias, end_span) = if self.check(TokenKind::Ident)
            && self.peek(0).lexeme == "as"
            && !self.peek(0).has_newline_before
        {
            self.advance();
            let a = self.expect(TokenKind::Ident, "Expected module alias after 'as'", None)?;
            (Some(a.lexeme), a.span)
        } else {
            (None, path.span.clone())
        };
        Ok(ImportDecl {
            span: imp.span.merge(&end_span),
            path: path.lexeme,
            alias,
        })
    }

    fn parse_optional_type_params(&mut self, ctx: &str) -> Result<Vec<String>, FlowError> {
        let mut type_params = Vec::new();
        if self.match_tok(TokenKind::Lt).is_some() {
            loop {
                let tp = self.expect(TokenKind::Ident, "Expected type parameter name", None)?;
                type_params.push(tp.lexeme);
                if self.match_tok(TokenKind::Comma).is_none() || self.check(TokenKind::Gt) {
                    break;
                }
            }
            self.expect(TokenKind::Gt, &format!("Expected '>' after {} type parameters", ctx), None)?;
        }
        Ok(type_params)
    }

    fn parse_type_decl(&mut self) -> Result<TypeDecl, FlowError> {
        let kw = self.expect(TokenKind::Type, "Expected 'type'", None)?;
        let name = self.expect(TokenKind::Ident, "Expected type name after 'type'", None)?;
        let type_params = self.parse_optional_type_params("type")?;
        self.expect(TokenKind::LBrace, "Expected '{' after type name", None)?;
        let mut fields = Vec::new();
        let mut invariants = Vec::new();
        while !self.check(TokenKind::RBrace) && !self.check(TokenKind::Eof) {
            if self.check(TokenKind::Require) {
                let rkw = self.advance();
                let cond = self.parse_expr_no_record()?;
                let cspan = rkw.span.merge(cond.span());
                invariants.push(Contract { kind: rkw.lexeme, expr: cond, span: cspan });
                continue;
            }
            if !invariants.is_empty() {
                let tok = self.peek(0).clone();
                return Err(FlowError::new(
                    "ParseError",
                    "P001",
                    format!("Expected 'require' invariant or '}}' after invariants (found {:?})", tok.lexeme),
                    Some(tok.span),
                )
                .with_hint("Place all record fields before 'require' invariant clauses."));
            }
            let fname = self.expect(TokenKind::Ident, "Expected field name in type declaration", None)?;
            self.expect(TokenKind::Colon, "Expected ':' after field name", None)?;
            let ftype = self.parse_type()?;
            let span = fname.span.merge(ftype.span());
            fields.push(FieldDef { name: fname.lexeme, type_ann: ftype, span });
            if self.match_tok(TokenKind::Comma).is_some() {
                continue;
            }
            if !self.check(TokenKind::RBrace) && !self.peek(0).has_newline_before {
                let tok = self.peek(0).clone();
                return Err(FlowError::new(
                    "ParseError",
                    "P001",
                    format!("Expected ',' or newline before {:?}", tok.lexeme),
                    Some(tok.span),
                ));
            }
        }
        let rbrace = self.expect(TokenKind::RBrace, "Expected '}' to close type declaration", None)?;
        Ok(TypeDecl {
            name: name.lexeme,
            type_params,
            fields,
            invariants,
            span: kw.span.merge(&rbrace.span),
        })
    }

    fn parse_enum_decl(&mut self) -> Result<EnumDecl, FlowError> {
        let kw = self.expect(TokenKind::Enum, "Expected 'enum'", None)?;
        let name = self.expect(TokenKind::Ident, "Expected enum name after 'enum'", None)?;
        let type_params = self.parse_optional_type_params("enum")?;
        self.expect(TokenKind::LBrace, "Expected '{' after enum header", None)?;
        let mut variants = Vec::new();
        while !self.check(TokenKind::RBrace) && !self.check(TokenKind::Eof) {
            let vname = self.expect(TokenKind::Ident, "Expected variant name in enum declaration", None)?;
            let (payload_type, end_span) = if self.match_tok(TokenKind::LParen).is_some() {
                let pt = self.parse_type()?;
                let rp = self.expect(TokenKind::RParen, "Expected ')' after variant payload type", None)?;
                (Some(pt), rp.span)
            } else {
                (None, vname.span.clone())
            };
            variants.push(VariantDef {
                name: vname.lexeme,
                payload_type,
                span: vname.span.merge(&end_span),
            });
            if self.match_tok(TokenKind::Comma).is_some() {
                continue;
            }
            if !self.check(TokenKind::RBrace) && !self.peek(0).has_newline_before {
                let tok = self.peek(0).clone();
                return Err(FlowError::new(
                    "ParseError",
                    "P001",
                    format!("Expected ',' or newline before {:?}", tok.lexeme),
                    Some(tok.span),
                ));
            }
        }
        let rbrace = self.expect(TokenKind::RBrace, "Expected '}' to close enum declaration", None)?;
        Ok(EnumDecl {
            name: name.lexeme,
            type_params,
            variants,
            span: kw.span.merge(&rbrace.span),
        })
    }

    fn parse_extern_fn_decl(&mut self) -> Result<ExternFnDecl, FlowError> {
        let ext_tok = self.expect(TokenKind::Extern, "Expected 'extern'", None)?;
        let binding = if self.check(TokenKind::Str) {
            Some(self.advance().lexeme)
        } else {
            None
        };
        self.expect(TokenKind::Fn, "Expected 'fn' after 'extern'", None)?;
        let name = self.expect(TokenKind::Ident, "Expected function name after 'extern fn'", None)?;
        let params = self.parse_params()?;
        self.expect(TokenKind::Arrow, "Expected '->' return type on extern fn declaration", None)?;
        let ret_type = self.parse_type()?;
        let mut end_span = ret_type.span().clone();
        let mut contracts = Vec::new();
        while self.check(TokenKind::Require) || self.check(TokenKind::Ensure) {
            let kw = self.advance();
            let cond = self.parse_expr_no_record()?;
            let cspan = kw.span.merge(cond.span());
            end_span = cspan.clone();
            contracts.push(Contract { kind: kw.lexeme, expr: cond, span: cspan });
        }
        Ok(ExternFnDecl {
            name: name.lexeme,
            binding,
            params,
            ret_type,
            contracts,
            span: ext_tok.span.merge(&end_span),
        })
    }

    fn parse_test_decl(&mut self) -> Result<TestDecl, FlowError> {
        let kw = self.expect(TokenKind::Test, "Expected 'test'", None)?;
        let name = self.expect(TokenKind::Str, "Expected test description string after 'test'", None)?;
        let body = self.parse_block()?;
        Ok(TestDecl {
            name: name.lexeme,
            span: kw.span.merge(&body.span),
            body,
        })
    }

    fn parse_fn_decl(&mut self) -> Result<FnDecl, FlowError> {
        let mut is_pure = false;
        let mut is_memo = false;
        let mut start_span: Option<crate::error::SourceSpan> = None;
        while self.check(TokenKind::Ident) && matches!(self.peek(0).lexeme.as_str(), "pure" | "memo") {
            let mtok = self.advance();
            if start_span.is_none() {
                start_span = Some(mtok.span);
            }
            if mtok.lexeme == "pure" {
                is_pure = true;
            } else {
                is_memo = true;
                is_pure = true;
            }
        }
        let fn_tok = self.expect(TokenKind::Fn, "Expected 'fn'", None)?;
        let decl_start = start_span.unwrap_or(fn_tok.span);
        let name = self.expect(TokenKind::Ident, "Expected function name after 'fn'", None)?;
        let type_params = self.parse_optional_type_params("fn")?;
        let params = self.parse_params()?;
        let ret_type = if self.match_tok(TokenKind::Arrow).is_some() {
            Some(self.parse_type()?)
        } else {
            None
        };
        let mut contracts = Vec::new();
        while self.check(TokenKind::Require) || self.check(TokenKind::Ensure) {
            let kw = self.advance();
            let cond = self.parse_expr_no_record()?;
            let cspan = kw.span.merge(cond.span());
            contracts.push(Contract { kind: kw.lexeme, expr: cond, span: cspan });
        }
        let body = self.parse_block()?;
        Ok(FnDecl {
            name: name.lexeme,
            is_pure,
            is_memo,
            type_params,
            params,
            ret_type,
            contracts,
            span: decl_start.merge(&body.span),
            body,
        })
    }

    fn parse_params(&mut self) -> Result<Vec<Param>, FlowError> {
        self.expect(TokenKind::LParen, "Expected '(' after function name", None)?;
        self.paren_depth += 1;
        let mut params = Vec::new();
        if !self.check(TokenKind::RParen) {
            loop {
                let pname = self.expect(TokenKind::Ident, "Expected parameter name", None)?;
                self.expect(
                    TokenKind::Colon,
                    "Expected ':' after parameter name",
                    Some("Parameters require type annotations, e.g. 'x: Int'."),
                )?;
                let ty = self.parse_type()?;
                let span = pname.span.merge(ty.span());
                params.push(Param { name: pname.lexeme, type_ann: ty, span });
                if self.match_tok(TokenKind::Comma).is_none() || self.check(TokenKind::RParen) {
                    break;
                }
            }
        }
        self.expect(TokenKind::RParen, "Expected ')' after parameter list", None)?;
        self.paren_depth -= 1;
        Ok(params)
    }

    fn parse_let_decl(&mut self) -> Result<LetDecl, FlowError> {
        let kw = self.expect(TokenKind::Let, "Expected 'let'", None)?;
        let is_mut = self.match_tok(TokenKind::Mut).is_some();
        let name = self.expect(TokenKind::Ident, "Expected variable name after 'let'", None)?;
        let type_ann = if self.match_tok(TokenKind::Colon).is_some() {
            Some(self.parse_type()?)
        } else {
            None
        };
        self.expect(TokenKind::Assign, "Expected '=' in let binding", None)?;
        let value = self.parse_expr()?;
        Ok(LetDecl {
            name: name.lexeme,
            is_mut,
            type_ann,
            span: kw.span.merge(value.span()),
            value,
        })
    }

    fn parse_block(&mut self) -> Result<Block, FlowError> {
        let lbrace = self.expect(TokenKind::LBrace, "Expected '{'", None)?;
        let saved_depth = self.paren_depth;
        let saved_rec = self.allow_record_lit;
        self.paren_depth = 0;
        self.allow_record_lit = true;
        let mut items = Vec::new();
        let res = (|| -> Result<(), FlowError> {
            while !self.check(TokenKind::RBrace) && !self.check(TokenKind::Eof) {
                if !items.is_empty() && !self.peek(0).has_newline_before {
                    let tok = self.peek(0).clone();
                    return Err(FlowError::new(
                        "ParseError",
                        "P001",
                        format!("Expected a newline before {:?}", tok.lexeme),
                        Some(tok.span),
                    )
                    .with_hint("Put each statement or expression inside a block on a new line."));
                }
                if self.check(TokenKind::Let) {
                    items.push(BlockItem::Let(self.parse_let_decl()?));
                } else if self.check(TokenKind::Ident) && self.peek(1).kind == TokenKind::Assign {
                    let target = self.advance();
                    self.advance(); // '='
                    let value = self.parse_expr()?;
                    let span = target.span.merge(value.span());
                    items.push(BlockItem::Assign { name: target.lexeme, value, span });
                } else {
                    let expr = self.parse_expr()?;
                    if self.check(TokenKind::Assign) && !self.peek(0).has_newline_before {
                        let eq_tok = self.advance();
                        let hint = match &expr {
                            Expr::Field { field, .. } => format!(
                                "Records are immutable; use copy-on-update syntax: Type {{ ..base, {}: new_val }}",
                                field
                            ),
                            Expr::Index { .. } => "Lists are immutable; build a new list or pass updated values.".to_string(),
                            _ => "Only local `let mut` variables can be reassigned.".to_string(),
                        };
                        return Err(FlowError::new(
                            "TypeError",
                            "T020",
                            "Cannot assign to a field, index, or expression",
                            Some(expr.span().merge(&eq_tok.span)),
                        )
                        .with_hint(hint));
                    }
                    items.push(BlockItem::Expr(expr));
                }
            }
            Ok(())
        })();
        self.paren_depth = saved_depth;
        self.allow_record_lit = saved_rec;
        res?;
        let rbrace = self.expect(TokenKind::RBrace, "Expected '}' to close block", None)?;
        Ok(Block {
            items,
            span: lbrace.span.merge(&rbrace.span),
        })
    }

    fn parse_type(&mut self) -> Result<TypeNode, FlowError> {
        if self.check(TokenKind::LParen) {
            let lp = self.advance();
            self.paren_depth += 1;
            let mut params = Vec::new();
            if !self.check(TokenKind::RParen) {
                loop {
                    params.push(self.parse_type()?);
                    if self.match_tok(TokenKind::Comma).is_none() || self.check(TokenKind::RParen) {
                        break;
                    }
                }
            }
            self.expect(TokenKind::RParen, "Expected ')' in function type", None)?;
            self.paren_depth -= 1;
            self.expect(TokenKind::Arrow, "Expected '->' after function parameter types", None)?;
            let ret = self.parse_type()?;
            let span = lp.span.merge(ret.span());
            return Ok(TypeNode::Fn {
                params,
                ret: Box::new(ret),
                span,
            });
        }
        let ident = self.expect(TokenKind::Ident, "Expected type name", None)?;
        if self.match_tok(TokenKind::Lt).is_some() {
            let mut args = Vec::new();
            loop {
                args.push(self.parse_type()?);
                if self.match_tok(TokenKind::Comma).is_none() || self.check(TokenKind::Gt) {
                    break;
                }
            }
            let gt = self.expect(
                TokenKind::Gt,
                &format!("Expected '>' after {} type arguments", ident.lexeme),
                None,
            )?;
            return Ok(TypeNode::Named {
                name: ident.lexeme,
                args,
                span: ident.span.merge(&gt.span),
            });
        }
        Ok(TypeNode::Named {
            name: ident.lexeme,
            args: Vec::new(),
            span: ident.span,
        })
    }

    fn parse_expr(&mut self) -> Result<Expr, FlowError> {
        if self.nesting_depth >= MAX_NESTING_DEPTH {
            let sp = self.peek(0).span.clone();
            return Err(FlowError::new(
                "ParseError",
                "P008",
                format!("Maximum expression nesting depth ({}) exceeded", MAX_NESTING_DEPTH),
                Some(sp),
            ));
        }
        self.nesting_depth += 1;
        let res = if self.is_lambda_start() {
            self.parse_lambda()
        } else {
            self.parse_pratt(0)
        };
        self.nesting_depth -= 1;
        res
    }

    fn parse_expr_no_record(&mut self) -> Result<Expr, FlowError> {
        let saved = self.allow_record_lit;
        self.allow_record_lit = false;
        let res = self.parse_expr();
        self.allow_record_lit = saved;
        res
    }

    fn is_lambda_start(&self) -> bool {
        if self.check(TokenKind::Pipe) {
            return true;
        }
        if self.check(TokenKind::Or) {
            let nxt = self.peek(1).kind;
            return matches!(nxt, TokenKind::Arrow | TokenKind::FatArrow);
        }
        false
    }

    fn parse_lambda(&mut self) -> Result<Expr, FlowError> {
        let mut params = Vec::new();
        let start_span;
        if self.check(TokenKind::Or) {
            start_span = self.advance().span;
        } else {
            start_span = self.expect(TokenKind::Pipe, "Expected '|' to start lambda", None)?.span;
            if !self.check(TokenKind::Pipe) {
                loop {
                    let pname = self.expect(TokenKind::Ident, "Expected lambda parameter name", None)?;
                    let (type_ann, end_span) = if self.match_tok(TokenKind::Colon).is_some() {
                        let ty = self.parse_type()?;
                        let sp = ty.span().clone();
                        (Some(ty), sp)
                    } else {
                        (None, pname.span.clone())
                    };
                    params.push(LambdaParam {
                        name: pname.lexeme,
                        type_ann,
                        span: pname.span.merge(&end_span),
                    });
                    if self.match_tok(TokenKind::Comma).is_none() || self.check(TokenKind::Pipe) {
                        break;
                    }
                }
            }
            self.expect(TokenKind::Pipe, "Expected '|' after lambda parameters", None)?;
        }
        let ret_type = if self.match_tok(TokenKind::Arrow).is_some() {
            Some(self.parse_type()?)
        } else {
            None
        };
        self.expect(TokenKind::FatArrow, "Expected '=>' in lambda expression", None)?;
        let body = if self.check(TokenKind::LBrace) {
            ArmBody::Block(self.parse_block()?)
        } else {
            ArmBody::Expr(self.parse_expr()?)
        };
        let span = start_span.merge(body.span());
        Ok(Expr::Lambda { params, ret_type, body: Box::new(body), span })
    }

    fn can_continue_infix(&self, tok: &Token) -> bool {
        if infix_bp(tok.kind).is_none() {
            return false;
        }
        if !tok.has_newline_before {
            return true;
        }
        tok.kind == TokenKind::PipeOp || self.paren_depth > 0
    }

    fn parse_pratt(&mut self, min_bp: u8) -> Result<Expr, FlowError> {
        let mut left = self.parse_unary()?;
        loop {
            let tok = self.peek(0).clone();
            if !self.can_continue_infix(&tok) {
                break;
            }
            let Some((lbp, rbp)) = infix_bp(tok.kind) else {
                break;
            };
            if lbp < min_bp {
                break;
            }
            let op_tok = self.advance();
            if op_tok.kind == TokenKind::PipeOp {
                let right = self.parse_postfix()?;
                let span = left.span().merge(right.span());
                left = Expr::Pipe {
                    left: Box::new(left),
                    target: Box::new(right),
                    span,
                };
                continue;
            }
            if is_comparison(op_tok.kind) {
                let right = self.parse_pratt(lbp + 1)?;
                let span = left.span().merge(right.span());
                left = Expr::Binary {
                    op: op_tok.lexeme,
                    left: Box::new(left),
                    right: Box::new(right),
                    span,
                };
                let nxt = self.peek(0).clone();
                if is_comparison(nxt.kind) && self.can_continue_infix(&nxt) {
                    return Err(FlowError::new(
                        "ParseError",
                        "P004",
                        format!("Chained comparison {:?} is not allowed", nxt.lexeme),
                        Some(nxt.span),
                    )
                    .with_hint("Combine comparisons explicitly with '&&', e.g. 'a < b && b < c'."));
                }
                continue;
            }
            let right = self.parse_pratt(rbp)?;
            let span = left.span().merge(right.span());
            left = Expr::Binary {
                op: op_tok.lexeme,
                left: Box::new(left),
                right: Box::new(right),
                span,
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, FlowError> {
        if self.check(TokenKind::Bang) || self.check(TokenKind::Minus) {
            let op = self.advance();
            // Allow exact i64::MIN literal (-9223372036854775808).
            if op.kind == TokenKind::Minus
                && self.peek(0).kind == TokenKind::Int
                && self.peek(0).lexeme == "9223372036854775808"
            {
                let num = self.advance();
                let span = op.span.merge(&num.span);
                return Ok(Expr::Int { value: i64::MIN, span });
            }
            self.nesting_depth += 1;
            if self.nesting_depth > MAX_NESTING_DEPTH {
                self.nesting_depth -= 1;
                return Err(FlowError::new(
                    "ParseError",
                    "P008",
                    format!("Maximum expression nesting depth ({}) exceeded", MAX_NESTING_DEPTH),
                    Some(op.span),
                )
                .with_hint("Simplify deeply nested expressions using intermediate 'let' bindings."));
            }
            let operand_res = self.parse_unary();
            self.nesting_depth -= 1;
            let operand = operand_res?;
            let span = op.span.merge(operand.span());
            return Ok(Expr::Unary {
                op: op.lexeme,
                operand: Box::new(operand),
                span,
            });
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<Expr, FlowError> {
        let mut expr = self.parse_primary()?;
        loop {
            if self.peek(0).has_newline_before && self.paren_depth == 0 {
                break;
            }
            if self.match_tok(TokenKind::LParen).is_some() {
                self.paren_depth += 1;
                let saved_rec = self.allow_record_lit;
                self.allow_record_lit = true;
                let args_res = self.parse_arg_list(TokenKind::RParen);
                let rp_res = if args_res.is_ok() {
                    self.expect(TokenKind::RParen, "Expected ')' after arguments", None)
                } else {
                    Err(args_res.as_ref().unwrap_err().clone())
                };
                self.allow_record_lit = saved_rec;
                self.paren_depth -= 1;
                let args = args_res?;
                let rp = rp_res?;
                let span = expr.span().merge(&rp.span);
                expr = Expr::Call {
                    callee: Box::new(expr),
                    args,
                    span,
                };
            } else if self.match_tok(TokenKind::LBracket).is_some() {
                self.paren_depth += 1;
                let saved_rec = self.allow_record_lit;
                self.allow_record_lit = true;
                let idx_res = self.parse_expr();
                let rb_res = if idx_res.is_ok() {
                    self.expect(TokenKind::RBracket, "Expected ']' after index expression", None)
                } else {
                    Err(idx_res.as_ref().unwrap_err().clone())
                };
                self.allow_record_lit = saved_rec;
                self.paren_depth -= 1;
                let idx = idx_res?;
                let rb = rb_res?;
                let span = expr.span().merge(&rb.span);
                expr = Expr::Index {
                    target: Box::new(expr),
                    index: Box::new(idx),
                    span,
                };
            } else if self.match_tok(TokenKind::Dot).is_some() {
                let f = self.expect(TokenKind::Ident, "Expected field name after '.'", None)?;
                let span = expr.span().merge(&f.span);
                expr = Expr::Field {
                    target: Box::new(expr),
                    field: f.lexeme,
                    span,
                };
            } else if self.match_tok(TokenKind::Question).is_some() {
                let q = self.prev().span.clone();
                let span = expr.span().merge(&q);
                expr = Expr::Try {
                    expr: Box::new(expr),
                    span,
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_arg_list(&mut self, stop: TokenKind) -> Result<Vec<Expr>, FlowError> {
        let mut args = Vec::new();
        if !self.check(stop) {
            loop {
                args.push(self.parse_expr()?);
                if self.match_tok(TokenKind::Comma).is_none() || self.check(stop) {
                    break;
                }
            }
        }
        Ok(args)
    }

    fn parse_primary(&mut self) -> Result<Expr, FlowError> {
        let tok = self.peek(0).clone();
        match tok.kind {
            TokenKind::Int => {
                self.advance();
                let v = tok.lexeme.parse::<i64>().map_err(|_| {
                    FlowError::new("ParseError", "P005", format!("Invalid integer literal {}", tok.lexeme), Some(tok.span.clone()))
                })?;
                Ok(Expr::Int { value: v, span: tok.span })
            }
            TokenKind::Float => {
                self.advance();
                let v = tok.lexeme.parse::<f64>().map_err(|_| {
                    FlowError::new("ParseError", "P005", format!("Invalid float literal {}", tok.lexeme), Some(tok.span.clone()))
                })?;
                Ok(Expr::Float { value: v, span: tok.span })
            }
            TokenKind::Str => {
                self.advance();
                Ok(Expr::Str { value: tok.lexeme, span: tok.span })
            }
            TokenKind::True => {
                self.advance();
                Ok(Expr::Bool { value: true, span: tok.span })
            }
            TokenKind::False => {
                self.advance();
                Ok(Expr::Bool { value: false, span: tok.span })
            }
            TokenKind::Ident => {
                if tok.lexeme == "dry_run" && self.peek(1).kind == TokenKind::LBrace {
                    self.parse_dry_run_expr()
                } else if tok.lexeme == "sandbox"
                    && self.peek(1).kind == TokenKind::LParen
                    && ((self.peek(2).kind == TokenKind::Ident && self.peek(3).kind == TokenKind::Colon)
                        || (self.peek(2).kind == TokenKind::RParen && self.peek(3).kind == TokenKind::LBrace))
                {
                    self.parse_sandbox_expr()
                } else if self.is_record_lit_start() {
                    self.parse_record_lit()
                } else {
                    self.advance();
                    Ok(Expr::Ident { name: tok.lexeme, span: tok.span })
                }
            }
            TokenKind::If => self.parse_if_expr(),
            TokenKind::For => self.parse_for_expr(),
            TokenKind::Loop => self.parse_loop_expr(),
            TokenKind::Break => {
                let kw = self.advance();
                let (value, end_span) = if !self.peek(0).has_newline_before
                    && !matches!(self.peek(0).kind, TokenKind::RBrace | TokenKind::Eof | TokenKind::Comma | TokenKind::RParen | TokenKind::RBracket)
                {
                    let v = self.parse_expr()?;
                    let sp = v.span().clone();
                    (Some(Box::new(v)), sp)
                } else {
                    (None, kw.span.clone())
                };
                Ok(Expr::Break { value, span: kw.span.merge(&end_span) })
            }
            TokenKind::Continue => {
                let kw = self.advance();
                Ok(Expr::Continue { span: kw.span })
            }
            TokenKind::Match => self.parse_match_expr(),
            TokenKind::LBrace => Ok(Expr::Block(self.parse_block()?)),
            TokenKind::LBracket => {
                let lb = self.advance();
                self.paren_depth += 1;
                let saved_rec = self.allow_record_lit;
                self.allow_record_lit = true;
                let elems_res = self.parse_arg_list(TokenKind::RBracket);
                let rb_res = if elems_res.is_ok() {
                    self.expect(TokenKind::RBracket, "Expected ']' to close list literal", None)
                } else {
                    Err(elems_res.as_ref().unwrap_err().clone())
                };
                self.allow_record_lit = saved_rec;
                self.paren_depth -= 1;
                let elements = elems_res?;
                let rb = rb_res?;
                Ok(Expr::List {
                    elements,
                    span: lb.span.merge(&rb.span),
                })
            }
            TokenKind::LParen => {
                let lp = self.advance();
                if let Some(rp) = self.match_tok(TokenKind::RParen) {
                    return Ok(Expr::Unit { span: lp.span.merge(&rp.span) });
                }
                self.paren_depth += 1;
                let saved_rec = self.allow_record_lit;
                self.allow_record_lit = true;
                let inner_res = self.parse_expr();
                let rp_res = if inner_res.is_ok() {
                    self.expect(TokenKind::RParen, "Expected ')' after expression", None)
                } else {
                    Err(inner_res.as_ref().unwrap_err().clone())
                };
                self.allow_record_lit = saved_rec;
                self.paren_depth -= 1;
                let inner = inner_res?;
                rp_res?;
                Ok(inner)
            }
            _ => {
                let found = if tok.kind == TokenKind::Eof {
                    "end of file".to_string()
                } else {
                    format!("{:?}", tok.lexeme)
                };
                Err(FlowError::new(
                    "ParseError",
                    "P005",
                    format!("Expected an expression, found {}", found),
                    Some(tok.span),
                ))
            }
        }
    }

    fn parse_if_expr(&mut self) -> Result<Expr, FlowError> {
        let kw = self.expect(TokenKind::If, "Expected 'if'", None)?;
        let cond = self.parse_expr_no_record()?;
        let then_block = self.parse_block()?;
        let mut end_span = then_block.span.clone();
        let else_branch = if self.match_tok(TokenKind::Else).is_some() {
            let br = if self.check(TokenKind::If) {
                let nested = self.parse_if_expr()?;
                end_span = nested.span().clone();
                ElseBranch::If(Box::new(nested))
            } else {
                let b = self.parse_block()?;
                end_span = b.span.clone();
                ElseBranch::Block(b)
            };
            Some(br)
        } else {
            None
        };
        Ok(Expr::If {
            cond: Box::new(cond),
            then_block,
            else_branch,
            span: kw.span.merge(&end_span),
        })
    }

    fn is_record_lit_start(&self) -> bool {
        if !self.allow_record_lit {
            return false;
        }
        let first = self.peek(0);
        if first.kind != TokenKind::Ident {
            return false;
        }
        let is_upper = first.lexeme.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false);
        is_upper && self.peek(1).kind == TokenKind::LBrace
    }

    fn parse_for_expr(&mut self) -> Result<Expr, FlowError> {
        let kw = self.expect(TokenKind::For, "Expected 'for'", None)?;
        let var = self.expect(TokenKind::Ident, "Expected loop variable name after 'for'", None)?;
        self.expect(TokenKind::In, "Expected 'in' after loop variable", None)?;
        let iter = self.parse_expr_no_record()?;
        let body = self.parse_block()?;
        let span = kw.span.merge(&body.span);
        Ok(Expr::For {
            var: var.lexeme,
            iter: Box::new(iter),
            body,
            span,
        })
    }

    fn parse_loop_expr(&mut self) -> Result<Expr, FlowError> {
        let kw = self.expect(TokenKind::Loop, "Expected 'loop'", None)?;
        if !(self.check(TokenKind::Ident) && self.peek(0).lexeme == "max") {
            let tok = self.peek(0).clone();
            return Err(FlowError::new(
                "ParseError",
                "P002",
                format!("Expected 'max <N>' after 'loop' (found {:?})", tok.lexeme),
                Some(tok.span),
            )
            .with_hint("Every 'loop' in Flow requires an explicit iteration bound, e.g. 'loop max 5 { ... }'."));
        }
        self.advance(); // contextual 'max'
        let max_iters = self.parse_expr_no_record()?;
        let body = self.parse_block()?;
        let mut end_span = body.span.clone();
        let else_branch = if self.match_tok(TokenKind::Else).is_some() {
            let eb = self.parse_block()?;
            end_span = eb.span.clone();
            Some(eb)
        } else {
            None
        };
        Ok(Expr::Loop {
            max_iters: Box::new(max_iters),
            body,
            else_branch,
            span: kw.span.merge(&end_span),
        })
    }

    fn parse_sandbox_expr(&mut self) -> Result<Expr, FlowError> {
        let kw = self.advance(); // 'sandbox'
        self.expect(TokenKind::LParen, "Expected '(' after 'sandbox'", None)?;
        self.paren_depth += 1;
        let mut options = Vec::new();
        if !self.check(TokenKind::RParen) {
            loop {
                let k = self.expect(TokenKind::Ident, "Expected sandbox option name", None)?;
                self.expect(TokenKind::Colon, "Expected ':' after sandbox option name", None)?;
                let v = self.parse_expr()?;
                options.push((k.lexeme, v));
                if self.match_tok(TokenKind::Comma).is_none() || self.check(TokenKind::RParen) {
                    break;
                }
            }
        }
        self.expect(TokenKind::RParen, "Expected ')' after sandbox options", None)?;
        self.paren_depth -= 1;
        let body = self.parse_block()?;
        let span = kw.span.merge(&body.span);
        Ok(Expr::Sandbox { options, body, span })
    }

    fn parse_dry_run_expr(&mut self) -> Result<Expr, FlowError> {
        let kw = self.advance(); // 'dry_run'
        let body = self.parse_block()?;
        let span = kw.span.merge(&body.span);
        Ok(Expr::DryRun { body, span })
    }

    fn parse_record_lit(&mut self) -> Result<Expr, FlowError> {
        let name = self.expect(TokenKind::Ident, "Expected record type name", None)?;
        self.expect(TokenKind::LBrace, "Expected '{' in record literal", None)?;
        let saved_depth = self.paren_depth;
        self.paren_depth = 0;
        let mut base: Option<Box<Expr>> = None;
        let mut fields = Vec::new();
        let res = (|| -> Result<(), FlowError> {
            if self.match_tok(TokenKind::DotDot).is_some() {
                let b = self.parse_expr()?;
                base = Some(Box::new(b));
                if self.match_tok(TokenKind::Comma).is_none()
                    && !self.check(TokenKind::RBrace)
                    && !self.peek(0).has_newline_before
                {
                    let tok = self.peek(0).clone();
                    return Err(FlowError::new(
                        "ParseError",
                        "P001",
                        format!("Expected ',' or newline after '..base' (found {:?})", tok.lexeme),
                        Some(tok.span),
                    ));
                }
            }
            while !self.check(TokenKind::RBrace) && !self.check(TokenKind::Eof) {
                if self.check(TokenKind::DotDot) {
                    let tok = self.peek(0).clone();
                    return Err(FlowError::new(
                        "ParseError",
                        "P001",
                        "'..base' must be the first item in a record update literal",
                        Some(tok.span),
                    ));
                }
                let fname = self.expect(TokenKind::Ident, "Expected field name in record literal", None)?;
                self.expect(TokenKind::Colon, "Expected ':' after field name", None)?;
                let value = self.parse_expr()?;
                let span = fname.span.merge(value.span());
                fields.push(RecordFieldInit { name: fname.lexeme, value, span });
                if self.match_tok(TokenKind::Comma).is_some() {
                    continue;
                }
                if !self.check(TokenKind::RBrace) && !self.peek(0).has_newline_before {
                    let tok = self.peek(0).clone();
                    return Err(FlowError::new(
                        "ParseError",
                        "P001",
                        format!("Expected ',' or newline before {:?}", tok.lexeme),
                        Some(tok.span),
                    ));
                }
            }
            Ok(())
        })();
        self.paren_depth = saved_depth;
        res?;
        let rb = self.expect(TokenKind::RBrace, "Expected '}' to close record literal", None)?;
        Ok(Expr::RecordLit {
            type_name: name.lexeme,
            base,
            fields,
            span: name.span.merge(&rb.span),
        })
    }

    fn parse_match_expr(&mut self) -> Result<Expr, FlowError> {
        let kw = self.expect(TokenKind::Match, "Expected 'match'", None)?;
        let subject = self.parse_expr_no_record()?;
        self.expect(TokenKind::LBrace, "Expected '{' after match subject", None)?;
        let saved_depth = self.paren_depth;
        self.paren_depth = 0;
        let mut arms = Vec::new();
        let res = (|| -> Result<(), FlowError> {
            while !self.check(TokenKind::RBrace) && !self.check(TokenKind::Eof) {
                if !arms.is_empty() && !self.peek(0).has_newline_before {
                    let tok = self.peek(0).clone();
                    return Err(FlowError::new(
                        "ParseError",
                        "P001",
                        format!("Expected a newline before match arm {:?}", tok.lexeme),
                        Some(tok.span),
                    ));
                }
                let pat = self.parse_pattern()?;
                self.expect(TokenKind::FatArrow, "Expected '=>' after match pattern", None)?;
                let body = if self.check(TokenKind::LBrace) {
                    ArmBody::Block(self.parse_block()?)
                } else {
                    ArmBody::Expr(self.parse_expr()?)
                };
                let span = pat.span().merge(body.span());
                arms.push(MatchArm { pattern: pat, body, span });
            }
            Ok(())
        })();
        self.paren_depth = saved_depth;
        res?;
        let rb = self.expect(TokenKind::RBrace, "Expected '}' to close match expression", None)?;
        let span = kw.span.merge(&rb.span);
        if arms.is_empty() {
            return Err(FlowError::new("ParseError", "P006", "Match expression must have at least one arm", Some(span)));
        }
        Ok(Expr::Match {
            subject: Box::new(subject),
            arms,
            span,
        })
    }

    fn parse_pattern(&mut self) -> Result<Pattern, FlowError> {
        let tok = self.peek(0).clone();
        if tok.kind == TokenKind::Ident && tok.lexeme == "_" {
            self.advance();
            return Ok(Pattern::Wildcard { span: tok.span });
        }
        if tok.kind == TokenKind::Ident && self.peek(1).kind == TokenKind::LParen {
            let kw = self.advance();
            self.advance();
            let inner = self.parse_pattern()?;
            let rp = self.expect(TokenKind::RParen, &format!("Expected ')' after {} pattern", kw.lexeme), None)?;
            return Ok(Pattern::Variant {
                name: kw.lexeme,
                inner: Some(Box::new(inner)),
                span: kw.span.merge(&rp.span),
            });
        }
        if tok.kind == TokenKind::Minus && matches!(self.peek(1).kind, TokenKind::Int | TokenKind::Float) {
            let minus = self.advance();
            let num = self.advance();
            let span = minus.span.merge(&num.span);
            let value = if num.kind == TokenKind::Int {
                LiteralValue::Int(-num.lexeme.parse::<i64>().unwrap_or(0))
            } else {
                LiteralValue::Float(-num.lexeme.parse::<f64>().unwrap_or(0.0))
            };
            return Ok(Pattern::Literal { value, span });
        }
        match tok.kind {
            TokenKind::Int => {
                self.advance();
                Ok(Pattern::Literal { value: LiteralValue::Int(tok.lexeme.parse().unwrap_or(0)), span: tok.span })
            }
            TokenKind::Float => {
                self.advance();
                Ok(Pattern::Literal { value: LiteralValue::Float(tok.lexeme.parse().unwrap_or(0.0)), span: tok.span })
            }
            TokenKind::Str => {
                self.advance();
                Ok(Pattern::Literal { value: LiteralValue::Str(tok.lexeme), span: tok.span })
            }
            TokenKind::True => {
                self.advance();
                Ok(Pattern::Literal { value: LiteralValue::Bool(true), span: tok.span })
            }
            TokenKind::False => {
                self.advance();
                Ok(Pattern::Literal { value: LiteralValue::Bool(false), span: tok.span })
            }
            TokenKind::Ident => {
                self.advance();
                Ok(Pattern::Ident { name: tok.lexeme, span: tok.span })
            }
            _ => Err(FlowError::new(
                "ParseError",
                "P007",
                format!("Invalid match pattern {:?}", tok.lexeme),
                Some(tok.span),
            )),
        }
    }
}
