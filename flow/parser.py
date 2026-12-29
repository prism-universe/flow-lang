"""Recursive-descent and Pratt parser for Flow v0.1."""

from __future__ import annotations

from flow.ast_nodes import (
    BinaryOp,
    Block,
    BoolLit,
    CallExpr,
    Contract,
    EnumDecl,
    Expr,
    ExternFnDecl,
    FieldAccess,
    FieldDef,
    FloatLit,
    FnDecl,
    FnTypeNode,
    Ident,
    IdentPattern,
    IfExpr,
    ImportDecl,
    IndexExpr,
    IntLit,
    LambdaExpr,
    LambdaParam,
    LetDecl,
    ListLit,
    LiteralPattern,
    MatchArm,
    MatchExpr,
    NamedTypeNode,
    Param,
    Pattern,
    PipeOp,
    Program,
    RecordFieldInit,
    RecordLit,
    StringLit,
    TopItem,
    TryExpr,
    TypeDecl,
    TypeNode,
    UnaryOp,
    UnitLit,
    VariantDef,
    VariantPattern,
    WildcardPattern,
)
from flow.errors import FlowError, SourceSpan
from flow.tokens import Token, TokenKind

# Binding powers: (left_bp, right_bp)
# Non-associative operators are handled explicitly in _parse_pratt.
INFIX_BP: dict[TokenKind, tuple[int, int]] = {
    TokenKind.PIPE_OP: (10, 11),  # |> left-associative
    TokenKind.OR: (20, 21),       # || left-associative
    TokenKind.AND: (30, 31),      # && left-associative
    TokenKind.EQ: (40, 40),       # == non-associative
    TokenKind.NEQ: (40, 40),      # != non-associative
    TokenKind.LT: (50, 50),       # <  non-associative
    TokenKind.LTE: (50, 50),      # <= non-associative
    TokenKind.GT: (50, 50),       # >  non-associative
    TokenKind.GTE: (50, 50),      # >= non-associative
    TokenKind.PLUS: (60, 61),     # +  left-associative
    TokenKind.MINUS: (60, 61),    # -  left-associative
    TokenKind.STAR: (70, 71),     # *  left-associative
    TokenKind.SLASH: (70, 71),    # /  left-associative
    TokenKind.PERCENT: (70, 71),  # %  left-associative
}

COMPARISON_OPS = {
    TokenKind.EQ,
    TokenKind.NEQ,
    TokenKind.LT,
    TokenKind.LTE,
    TokenKind.GT,
    TokenKind.GTE,
}

BASE_TYPES = {"Int", "Float", "String", "Bool", "Unit", "List"}


def _merge_span(start: SourceSpan, end: SourceSpan) -> SourceSpan:
    return SourceSpan(start.file, start.line, start.col, end.end_line, end.end_col)


class Parser:
    """LL(1) recursive-descent + Pratt parser for Flow v0.1."""

    def __init__(self, tokens: list[Token]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.paren_depth = 0
        self.allow_record_lit = True

    def parse(self) -> Program:
        items: list[TopItem] = []
        while not self._check(TokenKind.EOF):
            if items and not self._peek().has_newline_before:
                tok = self._peek()
                raise FlowError(
                    kind="ParseError",
                    code="P001",
                    message=f"Expected a newline before {tok.lexeme!r}",
                    span=tok.span,
                    hint="Place each top-level declaration or statement on its own line.",
                )
            items.append(self._parse_top_item())

        eof = self._peek()
        span = _merge_span(items[0].span, items[-1].span) if items else eof.span
        return Program(tuple(items), span)

    # ==================== Token Helpers ====================

    def _peek(self, offset: int = 0) -> Token:
        idx = self.pos + offset
        if idx >= len(self.tokens):
            return self.tokens[-1]
        return self.tokens[idx]

    def _prev(self) -> Token:
        return self.tokens[max(0, self.pos - 1)]

    def _check(self, kind: TokenKind) -> bool:
        return self._peek().kind == kind

    def _advance(self) -> Token:
        tok = self._peek()
        if tok.kind != TokenKind.EOF:
            self.pos += 1
        return tok

    def _match(self, *kinds: TokenKind) -> Token | None:
        if self._peek().kind in kinds:
            return self._advance()
        return None

    def _expect(self, kind: TokenKind, message: str, hint: str | None = None) -> Token:
        if self._check(kind):
            return self._advance()
        tok = self._peek()
        found = "end of file" if tok.kind == TokenKind.EOF else repr(tok.lexeme)
        raise FlowError(
            kind="ParseError",
            code="P002",
            message=f"{message} (found {found})",
            span=tok.span,
            hint=hint,
        )

    # ==================== Declarations & Blocks ====================

    def _parse_top_item(self) -> TopItem:
        if self._check(TokenKind.IMPORT):
            return self._parse_import_decl()
        if self._check(TokenKind.TYPE):
            return self._parse_type_decl()
        if self._check(TokenKind.ENUM):
            return self._parse_enum_decl()
        if self._check(TokenKind.EXTERN):
            return self._parse_extern_fn_decl()
        if self._check(TokenKind.FN):
            return self._parse_fn_decl()
        if self._check(TokenKind.LET):
            return self._parse_let_decl()
        return self._parse_expr()

    def _parse_enum_decl(self) -> EnumDecl:
        enum_tok = self._expect(TokenKind.ENUM, "Expected 'enum'")
        name_tok = self._expect(TokenKind.IDENT, "Expected enum name after 'enum'")
        type_params: list[str] = []
        if self._match(TokenKind.LT):
            while True:
                tp = self._expect(TokenKind.IDENT, "Expected type parameter name")
                type_params.append(tp.lexeme)
                if not self._match(TokenKind.COMMA):
                    break
                if self._check(TokenKind.GT):
                    break
            self._expect(TokenKind.GT, "Expected '>' after enum type parameters")
        self._expect(TokenKind.LBRACE, "Expected '{' after enum header")
        variants: list[VariantDef] = []
        while not self._check(TokenKind.RBRACE) and not self._check(TokenKind.EOF):
            vname = self._expect(TokenKind.IDENT, "Expected variant name in enum declaration")
            payload: TypeNode | None = None
            end_span = vname.span
            if self._match(TokenKind.LPAREN):
                payload = self._parse_type()
                rparen = self._expect(TokenKind.RPAREN, "Expected ')' after variant payload type")
                end_span = rparen.span
            variants.append(VariantDef(vname.lexeme, payload, _merge_span(vname.span, end_span)))
            if self._match(TokenKind.COMMA):
                continue
            if not self._check(TokenKind.RBRACE) and not self._peek().has_newline_before:
                tok = self._peek()
                raise FlowError(
                    kind="ParseError",
                    code="P001",
                    message=f"Expected ',' or newline before {tok.lexeme!r}",
                    span=tok.span,
                )
        rbrace = self._expect(TokenKind.RBRACE, "Expected '}' to close enum declaration")
        return EnumDecl(name_tok.lexeme, tuple(type_params), tuple(variants), _merge_span(enum_tok.span, rbrace.span))

    def _parse_import_decl(self) -> ImportDecl:
        imp_tok = self._expect(TokenKind.IMPORT, "Expected 'import'")
        path_tok = self._expect(TokenKind.STRING, "Expected module path string after 'import'")
        return ImportDecl(path_tok.lexeme, _merge_span(imp_tok.span, path_tok.span))

    def _parse_type_decl(self) -> TypeDecl:
        type_tok = self._expect(TokenKind.TYPE, "Expected 'type'")
        name_tok = self._expect(TokenKind.IDENT, "Expected type name after 'type'")
        self._expect(TokenKind.LBRACE, "Expected '{' after type name")
        fields: list[FieldDef] = []
        while not self._check(TokenKind.RBRACE) and not self._check(TokenKind.EOF):
            fname = self._expect(TokenKind.IDENT, "Expected field name in type declaration")
            self._expect(TokenKind.COLON, "Expected ':' after field name")
            ftype = self._parse_type()
            fields.append(FieldDef(fname.lexeme, ftype, _merge_span(fname.span, ftype.span)))
            if self._match(TokenKind.COMMA):
                continue
            if not self._check(TokenKind.RBRACE) and not self._peek().has_newline_before:
                tok = self._peek()
                raise FlowError(
                    kind="ParseError",
                    code="P001",
                    message=f"Expected ',' or newline before {tok.lexeme!r}",
                    span=tok.span,
                )
        rbrace = self._expect(TokenKind.RBRACE, "Expected '}' to close type declaration")
        return TypeDecl(name_tok.lexeme, tuple(fields), _merge_span(type_tok.span, rbrace.span))

    def _parse_extern_fn_decl(self) -> ExternFnDecl:
        ext_tok = self._expect(TokenKind.EXTERN, "Expected 'extern'")
        binding: str | None = None
        if self._check(TokenKind.STRING):
            binding = self._advance().lexeme
        self._expect(TokenKind.FN, "Expected 'fn' after 'extern'")
        name_tok = self._expect(TokenKind.IDENT, "Expected function name after 'extern fn'")
        self._expect(TokenKind.LPAREN, "Expected '(' after extern function name")
        self.paren_depth += 1
        params: list[Param] = []
        if not self._check(TokenKind.RPAREN):
            while True:
                params.append(self._parse_param())
                if not self._match(TokenKind.COMMA):
                    break
                if self._check(TokenKind.RPAREN):
                    break
        self._expect(TokenKind.RPAREN, "Expected ')' after extern parameter list")
        self.paren_depth -= 1
        self._expect(TokenKind.ARROW, "Expected '->' return type on extern fn declaration")
        ret_type = self._parse_type()
        contracts: list[Contract] = []
        end_span = ret_type.span
        while self._check(TokenKind.REQUIRE) or self._check(TokenKind.ENSURE):
            kw = self._advance()
            cond = self._parse_expr_no_record()
            c_span = _merge_span(kw.span, cond.span)
            contracts.append(Contract(kw.lexeme, cond, c_span))
            end_span = c_span
        return ExternFnDecl(
            name=name_tok.lexeme,
            binding=binding,
            params=tuple(params),
            ret_type=ret_type,
            contracts=tuple(contracts),
            span=_merge_span(ext_tok.span, end_span),
        )

    def _parse_fn_decl(self) -> FnDecl:
        fn_tok = self._expect(TokenKind.FN, "Expected 'fn'")
        name_tok = self._expect(TokenKind.IDENT, "Expected function name after 'fn'")
        self._expect(TokenKind.LPAREN, "Expected '(' after function name")
        self.paren_depth += 1
        params: list[Param] = []
        if not self._check(TokenKind.RPAREN):
            while True:
                params.append(self._parse_param())
                if not self._match(TokenKind.COMMA):
                    break
                if self._check(TokenKind.RPAREN):
                    break
        self._expect(TokenKind.RPAREN, "Expected ')' after parameter list")
        self.paren_depth -= 1

        ret_type: TypeNode | None = None
        if self._match(TokenKind.ARROW):
            ret_type = self._parse_type()

        contracts: list[Contract] = []
        while self._check(TokenKind.REQUIRE) or self._check(TokenKind.ENSURE):
            kw = self._advance()
            cond = self._parse_expr_no_record()
            contracts.append(
                Contract(
                    kind=kw.lexeme,
                    expr=cond,
                    span=_merge_span(kw.span, cond.span),
                )
            )

        body = self._parse_block()
        return FnDecl(
            name=name_tok.lexeme,
            params=tuple(params),
            ret_type=ret_type,
            contracts=tuple(contracts),
            body=body,
            span=_merge_span(fn_tok.span, body.span),
        )

    def _parse_param(self) -> Param:
        name_tok = self._expect(TokenKind.IDENT, "Expected parameter name")
        self._expect(TokenKind.COLON, "Expected ':' after parameter name", "Parameters require type annotations, e.g. 'x: Int'.")
        ty = self._parse_type()
        return Param(name=name_tok.lexeme, type_ann=ty, span=_merge_span(name_tok.span, ty.span))

    def _parse_let_decl(self) -> LetDecl:
        let_tok = self._expect(TokenKind.LET, "Expected 'let'")
        name_tok = self._expect(TokenKind.IDENT, "Expected variable name after 'let'")
        type_ann: TypeNode | None = None
        if self._match(TokenKind.COLON):
            type_ann = self._parse_type()
        self._expect(TokenKind.ASSIGN, "Expected '=' in let binding")
        value = self._parse_expr()
        return LetDecl(
            name=name_tok.lexeme,
            type_ann=type_ann,
            value=value,
            span=_merge_span(let_tok.span, value.span),
        )

    def _parse_block(self) -> Block:
        lbrace = self._expect(TokenKind.LBRACE, "Expected '{'")
        saved_depth = self.paren_depth
        saved_rec = self.allow_record_lit
        self.paren_depth = 0
        self.allow_record_lit = True
        items: list[LetDecl | Expr] = []
        try:
            while not self._check(TokenKind.RBRACE) and not self._check(TokenKind.EOF):
                if items and not self._peek().has_newline_before:
                    tok = self._peek()
                    raise FlowError(
                        kind="ParseError",
                        code="P001",
                        message=f"Expected a newline before {tok.lexeme!r}",
                        span=tok.span,
                        hint="Put each statement or expression inside a block on a new line.",
                    )
                if self._check(TokenKind.LET):
                    items.append(self._parse_let_decl())
                else:
                    items.append(self._parse_expr())
        finally:
            self.paren_depth = saved_depth
            self.allow_record_lit = saved_rec
        rbrace = self._expect(TokenKind.RBRACE, "Expected '}' to close block")
        return Block(tuple(items), _merge_span(lbrace.span, rbrace.span))

    # ==================== Types ====================

    def _parse_type(self) -> TypeNode:
        if self._check(TokenKind.LPAREN):
            lparen = self._advance()
            self.paren_depth += 1
            param_types: list[TypeNode] = []
            if not self._check(TokenKind.RPAREN):
                while True:
                    param_types.append(self._parse_type())
                    if not self._match(TokenKind.COMMA):
                        break
                    if self._check(TokenKind.RPAREN):
                        break
            self._expect(TokenKind.RPAREN, "Expected ')' in function type")
            self.paren_depth -= 1
            self._expect(TokenKind.ARROW, "Expected '->' after function parameter types")
            ret = self._parse_type()
            return FnTypeNode(tuple(param_types), ret, _merge_span(lparen.span, ret.span))

        ident = self._expect(TokenKind.IDENT, "Expected type name")
        if self._match(TokenKind.LT):
            args: list[TypeNode] = []
            while True:
                args.append(self._parse_type())
                if not self._match(TokenKind.COMMA):
                    break
                if self._check(TokenKind.GT):
                    break
            gt = self._expect(TokenKind.GT, f"Expected '>' after {ident.lexeme} type arguments")
            return NamedTypeNode(ident.lexeme, tuple(args), _merge_span(ident.span, gt.span))
        return NamedTypeNode(ident.lexeme, (), ident.span)

    # ==================== Expressions ====================

    def _parse_expr(self) -> Expr:
        if self._is_lambda_start():
            return self._parse_lambda()
        return self._parse_pratt(0)

    def _parse_expr_no_record(self) -> Expr:
        saved = self.allow_record_lit
        self.allow_record_lit = False
        try:
            return self._parse_expr()
        finally:
            self.allow_record_lit = saved

    def _is_lambda_start(self) -> bool:
        if self._check(TokenKind.PIPE):
            return True
        if self._check(TokenKind.OR):
            nxt = self._peek(1).kind
            return nxt in (TokenKind.ARROW, TokenKind.FAT_ARROW)
        return False

    def _parse_lambda(self) -> LambdaExpr:
        params: list[LambdaParam] = []
        if self._check(TokenKind.OR):
            start_tok = self._advance()
        else:
            start_tok = self._expect(TokenKind.PIPE, "Expected '|' to start lambda")
            if not self._check(TokenKind.PIPE):
                while True:
                    name_tok = self._expect(TokenKind.IDENT, "Expected lambda parameter name")
                    type_ann: TypeNode | None = None
                    end_span = name_tok.span
                    if self._match(TokenKind.COLON):
                        type_ann = self._parse_type()
                        end_span = type_ann.span
                    params.append(LambdaParam(name_tok.lexeme, type_ann, _merge_span(name_tok.span, end_span)))
                    if not self._match(TokenKind.COMMA):
                        break
                    if self._check(TokenKind.PIPE):
                        break
            self._expect(TokenKind.PIPE, "Expected '|' after lambda parameters")

        ret_type: TypeNode | None = None
        if self._match(TokenKind.ARROW):
            ret_type = self._parse_type()

        self._expect(TokenKind.FAT_ARROW, "Expected '=>' in lambda expression")
        body: Block | Expr
        if self._check(TokenKind.LBRACE):
            body = self._parse_block()
        else:
            body = self._parse_expr()
        return LambdaExpr(tuple(params), ret_type, body, _merge_span(start_tok.span, body.span))

    def _can_continue_infix(self, tok: Token) -> bool:
        if tok.kind not in INFIX_BP:
            return False
        if not tok.has_newline_before:
            return True
        # Multi-line pipelines (|>) are always allowed; other infix ops may wrap inside () / []
        return tok.kind == TokenKind.PIPE_OP or self.paren_depth > 0

    def _parse_pratt(self, min_bp: int) -> Expr:
        left = self._parse_unary()

        while True:
            tok = self._peek()
            if not self._can_continue_infix(tok):
                break
            lbp, rbp = INFIX_BP[tok.kind]
            if lbp < min_bp:
                break

            op_tok = self._advance()
            if op_tok.kind == TokenKind.PIPE_OP:
                right = self._parse_postfix()
                left = PipeOp(left, right, _merge_span(left.span, right.span))
                continue

            if op_tok.kind in COMPARISON_OPS:
                right = self._parse_pratt(lbp + 1)
                left = BinaryOp(op_tok.lexeme, left, right, _merge_span(left.span, right.span))
                nxt = self._peek()
                if nxt.kind in COMPARISON_OPS and self._can_continue_infix(nxt):
                    raise FlowError(
                        kind="ParseError",
                        code="P004",
                        message=f"Chained comparison {nxt.lexeme!r} is not allowed",
                        span=nxt.span,
                        hint="Combine comparisons explicitly with '&&', e.g. 'a < b && b < c'.",
                    )
                continue

            right = self._parse_pratt(rbp)
            left = BinaryOp(op_tok.lexeme, left, right, _merge_span(left.span, right.span))

        return left

    def _parse_unary(self) -> Expr:
        if self._check(TokenKind.BANG) or self._check(TokenKind.MINUS):
            op = self._advance()
            operand = self._parse_unary()
            return UnaryOp(op.lexeme, operand, _merge_span(op.span, operand.span))
        return self._parse_postfix()

    def _parse_postfix(self) -> Expr:
        expr = self._parse_primary()
        while True:
            nxt = self._peek()
            if nxt.has_newline_before and self.paren_depth == 0:
                break
            if self._match(TokenKind.LPAREN):
                self.paren_depth += 1
                saved_rec = self.allow_record_lit
                self.allow_record_lit = True
                try:
                    args = self._parse_arg_list(TokenKind.RPAREN)
                    rparen = self._expect(TokenKind.RPAREN, "Expected ')' after arguments")
                finally:
                    self.allow_record_lit = saved_rec
                    self.paren_depth -= 1
                expr = CallExpr(expr, tuple(args), _merge_span(expr.span, rparen.span))
            elif self._match(TokenKind.LBRACKET):
                self.paren_depth += 1
                saved_rec = self.allow_record_lit
                self.allow_record_lit = True
                try:
                    idx = self._parse_expr()
                    rbracket = self._expect(TokenKind.RBRACKET, "Expected ']' after index expression")
                finally:
                    self.allow_record_lit = saved_rec
                    self.paren_depth -= 1
                expr = IndexExpr(expr, idx, _merge_span(expr.span, rbracket.span))
            elif self._match(TokenKind.DOT):
                field_tok = self._expect(TokenKind.IDENT, "Expected field name after '.'")
                expr = FieldAccess(expr, field_tok.lexeme, _merge_span(expr.span, field_tok.span))
            elif self._match(TokenKind.QUESTION):
                q_tok = self._prev()
                expr = TryExpr(expr, _merge_span(expr.span, q_tok.span))
            else:
                break
        return expr

    def _parse_arg_list(self, stop_kind: TokenKind) -> list[Expr]:
        args: list[Expr] = []
        if not self._check(stop_kind):
            while True:
                args.append(self._parse_expr())
                if not self._match(TokenKind.COMMA):
                    break
                if self._check(stop_kind):
                    break
        return args

    def _parse_primary(self) -> Expr:
        tok = self._peek()
        if tok.kind == TokenKind.INT:
            self._advance()
            return IntLit(int(tok.lexeme), tok.span)
        if tok.kind == TokenKind.FLOAT:
            self._advance()
            return FloatLit(float(tok.lexeme), tok.span)
        if tok.kind == TokenKind.STRING:
            self._advance()
            return StringLit(tok.lexeme, tok.span)
        if tok.kind == TokenKind.TRUE:
            self._advance()
            return BoolLit(True, tok.span)
        if tok.kind == TokenKind.FALSE:
            self._advance()
            return BoolLit(False, tok.span)
        if tok.kind == TokenKind.IDENT:
            if self._is_record_lit_start():
                return self._parse_record_lit()
            self._advance()
            return Ident(tok.lexeme, tok.span)
        if tok.kind == TokenKind.IF:
            return self._parse_if_expr()
        if tok.kind == TokenKind.MATCH:
            return self._parse_match_expr()
        if tok.kind == TokenKind.LBRACE:
            return self._parse_block()
        if tok.kind == TokenKind.LBRACKET:
            lbracket = self._advance()
            self.paren_depth += 1
            saved_rec = self.allow_record_lit
            self.allow_record_lit = True
            try:
                elems = self._parse_arg_list(TokenKind.RBRACKET)
                rbracket = self._expect(TokenKind.RBRACKET, "Expected ']' to close list literal")
            finally:
                self.allow_record_lit = saved_rec
                self.paren_depth -= 1
            return ListLit(tuple(elems), _merge_span(lbracket.span, rbracket.span))
        if tok.kind == TokenKind.LPAREN:
            lparen = self._advance()
            if self._match(TokenKind.RPAREN):
                rparen = self._prev()
                return UnitLit(_merge_span(lparen.span, rparen.span))
            self.paren_depth += 1
            saved_rec = self.allow_record_lit
            self.allow_record_lit = True
            try:
                inner = self._parse_expr()
                self._expect(TokenKind.RPAREN, "Expected ')' after expression")
            finally:
                self.allow_record_lit = saved_rec
                self.paren_depth -= 1
            return inner

        found = "end of file" if tok.kind == TokenKind.EOF else repr(tok.lexeme)
        raise FlowError(
            kind="ParseError",
            code="P005",
            message=f"Expected an expression, found {found}",
            span=tok.span,
        )

    def _parse_if_expr(self) -> IfExpr:
        if_tok = self._expect(TokenKind.IF, "Expected 'if'")
        cond = self._parse_expr_no_record()
        then_block = self._parse_block()
        else_branch: Block | IfExpr | None = None
        end_span = then_block.span
        if self._match(TokenKind.ELSE):
            if self._check(TokenKind.IF):
                else_branch = self._parse_if_expr()
            else:
                else_branch = self._parse_block()
            end_span = else_branch.span
        return IfExpr(cond, then_block, else_branch, _merge_span(if_tok.span, end_span))

    def _is_record_lit_start(self) -> bool:
        if not self.allow_record_lit:
            return False
        first = self._peek(0)
        if first.kind != TokenKind.IDENT or not first.lexeme[0].isupper():
            return False
        return self._peek(1).kind == TokenKind.LBRACE

    def _parse_record_lit(self) -> RecordLit:
        name_tok = self._expect(TokenKind.IDENT, "Expected record type name")
        self._expect(TokenKind.LBRACE, "Expected '{' in record literal")
        saved_depth = self.paren_depth
        self.paren_depth = 0
        fields: list[RecordFieldInit] = []
        try:
            while not self._check(TokenKind.RBRACE) and not self._check(TokenKind.EOF):
                fname = self._expect(TokenKind.IDENT, "Expected field name in record literal")
                self._expect(TokenKind.COLON, "Expected ':' after field name")
                val = self._parse_expr()
                fields.append(RecordFieldInit(fname.lexeme, val, _merge_span(fname.span, val.span)))
                if self._match(TokenKind.COMMA):
                    continue
                if not self._check(TokenKind.RBRACE) and not self._peek().has_newline_before:
                    tok = self._peek()
                    raise FlowError(
                        kind="ParseError",
                        code="P001",
                        message=f"Expected ',' or newline before {tok.lexeme!r}",
                        span=tok.span,
                    )
        finally:
            self.paren_depth = saved_depth
        rbrace = self._expect(TokenKind.RBRACE, "Expected '}' to close record literal")
        return RecordLit(name_tok.lexeme, tuple(fields), _merge_span(name_tok.span, rbrace.span))

    def _parse_match_expr(self) -> MatchExpr:
        match_tok = self._expect(TokenKind.MATCH, "Expected 'match'")
        subject = self._parse_expr_no_record()
        self._expect(TokenKind.LBRACE, "Expected '{' after match subject")
        saved_depth = self.paren_depth
        self.paren_depth = 0
        arms: list[MatchArm] = []
        try:
            while not self._check(TokenKind.RBRACE) and not self._check(TokenKind.EOF):
                if arms and not self._peek().has_newline_before:
                    tok = self._peek()
                    raise FlowError(
                        kind="ParseError",
                        code="P001",
                        message=f"Expected a newline before match arm {tok.lexeme!r}",
                        span=tok.span,
                    )
                pat = self._parse_pattern()
                self._expect(TokenKind.FAT_ARROW, "Expected '=>' after match pattern")
                body: Block | Expr
                if self._check(TokenKind.LBRACE):
                    body = self._parse_block()
                else:
                    body = self._parse_expr()
                arms.append(MatchArm(pat, body, _merge_span(pat.span, body.span)))
        finally:
            self.paren_depth = saved_depth
        rbrace = self._expect(TokenKind.RBRACE, "Expected '}' to close match expression")
        if not arms:
            raise FlowError("ParseError", "P006", "Match expression must have at least one arm", _merge_span(match_tok.span, rbrace.span))
        return MatchExpr(subject, tuple(arms), _merge_span(match_tok.span, rbrace.span))

    def _parse_pattern(self) -> Pattern:
        tok = self._peek()
        if tok.kind == TokenKind.IDENT and tok.lexeme == "_":
            self._advance()
            return WildcardPattern(tok.span)
        if tok.kind == TokenKind.IDENT and self._peek(1).kind == TokenKind.LPAREN:
            kw = self._advance()
            self._advance()
            inner = self._parse_pattern()
            rparen = self._expect(TokenKind.RPAREN, f"Expected ')' after {kw.lexeme} pattern")
            return VariantPattern(kw.lexeme, inner, _merge_span(kw.span, rparen.span))
        if tok.kind == TokenKind.MINUS and self._peek(1).kind in (TokenKind.INT, TokenKind.FLOAT):
            minus = self._advance()
            num = self._advance()
            val: int | float = -int(num.lexeme) if num.kind == TokenKind.INT else -float(num.lexeme)
            return LiteralPattern(val, _merge_span(minus.span, num.span))
        if tok.kind == TokenKind.INT:
            self._advance()
            return LiteralPattern(int(tok.lexeme), tok.span)
        if tok.kind == TokenKind.FLOAT:
            self._advance()
            return LiteralPattern(float(tok.lexeme), tok.span)
        if tok.kind == TokenKind.STRING:
            self._advance()
            return LiteralPattern(tok.lexeme, tok.span)
        if tok.kind == TokenKind.TRUE:
            self._advance()
            return LiteralPattern(True, tok.span)
        if tok.kind == TokenKind.FALSE:
            self._advance()
            return LiteralPattern(False, tok.span)
        if tok.kind == TokenKind.IDENT:
            self._advance()
            return IdentPattern(tok.lexeme, tok.span)
        raise FlowError("ParseError", "P007", f"Invalid match pattern {tok.lexeme!r}", tok.span)
