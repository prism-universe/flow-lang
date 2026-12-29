"""AST-to-bytecode compiler for Flow v0.2."""

from __future__ import annotations

from dataclasses import dataclass, field

from flow.ast_nodes import (
    BinaryOp,
    Block,
    BoolLit,
    CallExpr,
    EnumDecl,
    Expr,
    ExternFnDecl,
    FieldAccess,
    FloatLit,
    FnDecl,
    Ident,
    IdentPattern,
    IfExpr,
    ImportDecl,
    IndexExpr,
    IntLit,
    LambdaExpr,
    LetDecl,
    ListLit,
    LiteralPattern,
    MatchExpr,
    Pattern,
    PipeOp,
    Program,
    RecordLit,
    StringLit,
    TryExpr,
    TypeDecl,
    UnaryOp,
    UnitLit,
    VariantPattern,
    WildcardPattern,
)
from flow.bytecode import CodeObject, Instruction, OpCode, UpvalueSpec
from flow.checker import VariantInfo, default_variant_infos
from flow.errors import SourceSpan
from flow.stdlib import STDLIB_NAMES

BINARY_OPCODES: dict[str, OpCode] = {
    "+": OpCode.ADD,
    "-": OpCode.SUB,
    "*": OpCode.MUL,
    "/": OpCode.DIV,
    "%": OpCode.MOD,
    "==": OpCode.EQ,
    "!=": OpCode.NEQ,
    "<": OpCode.LT,
    "<=": OpCode.LTE,
    ">": OpCode.GT,
    ">=": OpCode.GTE,
}

BUILTIN_NAMES = (
    "print",
    "str",
    "len",
    "len_str",
    "range",
    "push",
    "concat",
    "map",
    "filter",
    "reduce",
    "assert",
    *STDLIB_NAMES,
)


@dataclass
class CompiledModule:
    """Output of compiling a Flow Program."""

    main_code: CodeObject
    global_names: list[str]
    builtin_slots: dict[str, int]
    extern_slots: dict[str, int] = field(default_factory=dict)


@dataclass
class _FnState:
    code: CodeObject
    parent: _FnState | None
    scopes: list[dict[str, int]] = field(default_factory=lambda: [{}])
    next_local: int = 0
    upvalue_map: dict[str, int] = field(default_factory=dict)

    def alloc_local(self) -> int:
        slot = self.next_local
        self.next_local += 1
        if self.next_local > self.code.local_count:
            self.code.local_count = self.next_local
        return slot

    def push_scope(self) -> None:
        self.scopes.append({})

    def pop_scope(self) -> None:
        self.scopes.pop()

    def define_local(self, name: str) -> int:
        # Always allocate a fresh slot on shadow so existing closures keep their captured slot
        slot = self.alloc_local()
        self.scopes[-1][name] = slot
        return slot

    def lookup_local(self, name: str) -> int | None:
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return None

    def add_upvalue(self, is_local: bool, index: int, name: str) -> int:
        for idx, uv in enumerate(self.code.upvalues):
            if uv.is_local == is_local and uv.index == index:
                return idx
        idx = len(self.code.upvalues)
        self.code.upvalues.append(UpvalueSpec(is_local, index, name))
        self.upvalue_map[name] = idx
        return idx

    def resolve_local_or_upvalue(self, name: str) -> tuple[str, int] | None:
        local = self.lookup_local(name)
        if local is not None:
            return ("local", local)
        if self.parent is None:
            return None
        # Only capture locals/upvalues from enclosing non-module functions/blocks
        parent_res = self.parent.resolve_local_or_upvalue(name)
        if parent_res is None:
            return None
        kind, idx = parent_res
        if kind == "local":
            return ("upvalue", self.add_upvalue(True, idx, name))
        return ("upvalue", self.add_upvalue(False, idx, name))


class BytecodeCompiler:
    """Compiles a type-checked Flow AST into a CompiledModule."""

    def __init__(self, variant_infos: dict[str, VariantInfo] | None = None) -> None:
        self.global_names: list[str] = []
        self.global_slots: dict[str, int] = {}
        self.builtin_slots: dict[str, int] = {}
        self.extern_slots: dict[str, int] = {}
        self.variant_infos = variant_infos if variant_infos is not None else default_variant_infos()
        for name in BUILTIN_NAMES:
            slot = self._alloc_global(name)
            self.builtin_slots[name] = slot

    def _alloc_global(self, name: str) -> int:
        slot = len(self.global_names)
        self.global_names.append(name)
        self.global_slots[name] = slot
        return slot

    def compile(self, program: Program) -> CompiledModule:
        # Pass 1: reserve slots for all top-level functions & extern wrappers
        fn_slot_map: dict[str, int] = {}
        for item in program.items:
            if isinstance(item, FnDecl):
                fn_slot_map[item.name] = self._alloc_global(item.name)
            elif isinstance(item, ExternFnDecl):
                fn_slot_map[item.name] = self._alloc_global(item.name)
                raw_slot = self._alloc_global(f"__extern_raw_{item.name}")
                self.extern_slots[item.name] = raw_slot

        main_code = CodeObject(name="<module>", arity=0, local_count=0, is_function=False)
        mod_state = _FnState(code=main_code, parent=None)

        # Reserve 2 header instruction slots per top-level fn/extern so every fn is initialized
        # before the first top-level statement runs, without shifting any jump targets.
        num_fns = len(fn_slot_map)
        for _ in range(num_fns * 2):
            main_code.emit(OpCode.LOAD_UNIT, None, program.span)

        # Compile top-level items in source order so top-level let shadowing & closures match exactly
        fn_inits: list[tuple[int, CodeObject, SourceSpan]] = []
        top_stmts = [item for item in program.items if not isinstance(item, (TypeDecl, EnumDecl, ImportDecl, FnDecl, ExternFnDecl))]
        last_stmt_id = id(top_stmts[-1]) if top_stmts else None
        has_value = False

        for item in program.items:
            if isinstance(item, (TypeDecl, EnumDecl, ImportDecl)):
                continue
            if isinstance(item, ExternFnDecl):
                ext_code = self._compile_extern_wrapper(item, mod_state)
                fn_inits.append((fn_slot_map[item.name], ext_code, item.span))
            elif isinstance(item, FnDecl):
                fn_code = self._compile_fn_decl(item, mod_state)
                fn_inits.append((fn_slot_map[item.name], fn_code, item.span))
            elif isinstance(item, LetDecl):
                self._compile_expr(item.value, mod_state)
                slot = self._alloc_global(item.name)
                main_code.emit(OpCode.STORE_GLOBAL, slot, item.span)
                if id(item) == last_stmt_id:
                    main_code.emit(OpCode.LOAD_UNIT, None, item.span)
                    has_value = True
            else:
                self._compile_expr(item, mod_state)
                if id(item) == last_stmt_id:
                    has_value = True
                else:
                    main_code.emit(OpCode.POP, None, item.span)

        # Patch reserved prologue slots with MAKE_CLOSURE + STORE_GLOBAL for every top-level fn
        for i, (slot, fn_code, span) in enumerate(fn_inits):
            c_idx = main_code.add_const(fn_code)
            main_code.replace_instr(i * 2, OpCode.MAKE_CLOSURE, c_idx, span)
            main_code.replace_instr(i * 2 + 1, OpCode.STORE_GLOBAL, slot, span)

        if not has_value:
            main_code.emit(OpCode.LOAD_UNIT, None, program.span)
        main_code.emit(OpCode.RETURN, None, program.span)

        return CompiledModule(
            main_code=main_code,
            global_names=self.global_names,
            builtin_slots=self.builtin_slots,
            extern_slots=self.extern_slots,
        )

    def _compile_extern_wrapper(self, ext: ExternFnDecl, parent: _FnState) -> CodeObject:
        code = CodeObject(name=ext.name, arity=len(ext.params), local_count=0, is_function=True)
        state = _FnState(code=code, parent=parent)
        param_slots = [state.define_local(p.name) for p in ext.params]

        for contract in ext.contracts:
            if contract.kind == "require":
                self._compile_expr(contract.expr, state)
                code.emit(OpCode.CHECK_REQUIRE, (ext.name, contract.span), contract.span)

        code.emit(OpCode.LOAD_GLOBAL, self.extern_slots[ext.name], ext.span)
        for slot in param_slots:
            code.emit(OpCode.LOAD_LOCAL, slot, ext.span)
        code.emit(OpCode.CALL, len(param_slots), ext.span)

        ensures = [c for c in ext.contracts if c.kind == "ensure"]
        if ensures:
            result_slot = state.define_local("result")
            code.result_slot = result_slot
            code.emit(OpCode.STORE_LOCAL, result_slot, ext.span)
            code.ensure_ip = len(code.instructions)
            for contract in ensures:
                self._compile_expr(contract.expr, state)
                code.emit(OpCode.CHECK_ENSURE, (ext.name, contract.span), contract.span)
            code.emit(OpCode.LOAD_LOCAL, result_slot, ext.span)

        code.emit(OpCode.RETURN, None, ext.span)
        return code

    def _compile_fn_decl(self, fn: FnDecl, parent: _FnState) -> CodeObject:
        code = CodeObject(
            name=fn.name,
            arity=len(fn.params),
            local_count=0,
            is_function=True,
        )
        state = _FnState(code=code, parent=parent)
        for p in fn.params:
            state.define_local(p.name)

        # Preconditions
        for contract in fn.contracts:
            if contract.kind == "require":
                self._compile_expr(contract.expr, state)
                code.emit(OpCode.CHECK_REQUIRE, (fn.name, contract.span), contract.span)

        # Function body
        self._compile_block(fn.body, state)

        # Postconditions
        ensures = [c for c in fn.contracts if c.kind == "ensure"]
        if ensures:
            result_slot = state.define_local("result")
            code.result_slot = result_slot
            code.emit(OpCode.STORE_LOCAL, result_slot, fn.span)
            code.ensure_ip = len(code.instructions)
            for contract in ensures:
                self._compile_expr(contract.expr, state)
                code.emit(OpCode.CHECK_ENSURE, (fn.name, contract.span), contract.span)
            code.emit(OpCode.LOAD_LOCAL, result_slot, fn.span)

        code.emit(OpCode.RETURN, None, fn.span)
        return code

    def _compile_lambda(self, expr: LambdaExpr, parent: _FnState) -> CodeObject:
        code = CodeObject(
            name="<lambda>",
            arity=len(expr.params),
            local_count=0,
            is_function=True,
        )
        state = _FnState(code=code, parent=parent)
        for p in expr.params:
            state.define_local(p.name)
        if isinstance(expr.body, Block):
            self._compile_block(expr.body, state)
        else:
            self._compile_expr(expr.body, state)
        code.emit(OpCode.RETURN, None, expr.span)
        return code

    def _compile_block(self, block: Block, state: _FnState) -> None:
        state.push_scope()
        try:
            if not block.items:
                state.code.emit(OpCode.LOAD_UNIT, None, block.span)
                return
            for idx, item in enumerate(block.items):
                is_last = idx == len(block.items) - 1
                if isinstance(item, LetDecl):
                    self._compile_expr(item.value, state)
                    slot = state.define_local(item.name)
                    state.code.emit(OpCode.STORE_LOCAL, slot, item.span)
                    if is_last:
                        state.code.emit(OpCode.LOAD_UNIT, None, item.span)
                else:
                    self._compile_expr(item, state)
                    if not is_last:
                        state.code.emit(OpCode.POP, None, item.span)
        finally:
            state.pop_scope()

    def _compile_var_load(self, name: str, state: _FnState, span: SourceSpan) -> None:
        # Check locals/upvalues first (covers function params, block lets, and closures)
        res = state.resolve_local_or_upvalue(name)
        if res is not None:
            kind, idx = res
            op = OpCode.LOAD_LOCAL if kind == "local" else OpCode.LOAD_UPVALUE
            state.code.emit(op, idx, span)
            return
        if name in self.global_slots:
            state.code.emit(OpCode.LOAD_GLOBAL, self.global_slots[name], span)
            return
        raise RuntimeError(f"Unresolved variable during compilation: {name!r}")

    def _compile_expr(self, expr: Expr, state: _FnState) -> None:
        code = state.code

        if isinstance(expr, (IntLit, FloatLit, StringLit, BoolLit)):
            idx = code.add_const(expr.value)
            code.emit(OpCode.LOAD_CONST, idx, expr.span)
            return

        if isinstance(expr, UnitLit):
            code.emit(OpCode.LOAD_UNIT, None, expr.span)
            return

        if isinstance(expr, Ident):
            if (
                expr.name in self.variant_infos
                and self.variant_infos[expr.name].payload_type is None
                and state.resolve_local_or_upvalue(expr.name) is None
                and expr.name not in self.global_slots
            ):
                vi = self.variant_infos[expr.name]
                code.emit(OpCode.MAKE_VARIANT, (vi.enum_name, vi.tag_index, vi.name, False), expr.span)
                return
            self._compile_var_load(expr.name, state, expr.span)
            return

        if isinstance(expr, Block):
            self._compile_block(expr, state)
            return

        if isinstance(expr, LambdaExpr):
            lam_code = self._compile_lambda(expr, state)
            c_idx = code.add_const(lam_code)
            code.emit(OpCode.MAKE_CLOSURE, c_idx, expr.span)
            return

        if isinstance(expr, ListLit):
            for el in expr.elements:
                self._compile_expr(el, state)
            code.emit(OpCode.BUILD_LIST, len(expr.elements), expr.span)
            return

        if isinstance(expr, RecordLit):
            field_names: list[str] = []
            for f in expr.fields:
                field_names.append(f.name)
                self._compile_expr(f.value, state)
            code.emit(OpCode.BUILD_RECORD, (expr.type_name, tuple(field_names)), expr.span)
            return

        if isinstance(expr, FieldAccess):
            self._compile_expr(expr.target, state)
            code.emit(OpCode.GET_FIELD, expr.field, expr.span)
            return

        if isinstance(expr, IndexExpr):
            self._compile_expr(expr.target, state)
            self._compile_expr(expr.index, state)
            code.emit(OpCode.INDEX_LIST, None, expr.span)
            return

        if isinstance(expr, UnaryOp):
            self._compile_expr(expr.operand, state)
            op = OpCode.NOT if expr.op == "!" else OpCode.NEG
            code.emit(op, None, expr.span)
            return

        if isinstance(expr, BinaryOp):
            if expr.op == "&&":
                self._compile_expr(expr.left, state)
                j_false = code.emit(OpCode.JUMP_IF_FALSE, 0, expr.span)
                self._compile_expr(expr.right, state)
                j_end = code.emit(OpCode.JUMP, 0, expr.span)
                code.patch_jump(j_false, len(code.instructions))
                f_idx = code.add_const(False)
                code.emit(OpCode.LOAD_CONST, f_idx, expr.span)
                code.patch_jump(j_end, len(code.instructions))
                return
            if expr.op == "||":
                self._compile_expr(expr.left, state)
                j_true = code.emit(OpCode.JUMP_IF_TRUE, 0, expr.span)
                self._compile_expr(expr.right, state)
                j_end = code.emit(OpCode.JUMP, 0, expr.span)
                code.patch_jump(j_true, len(code.instructions))
                t_idx = code.add_const(True)
                code.emit(OpCode.LOAD_CONST, t_idx, expr.span)
                code.patch_jump(j_end, len(code.instructions))
                return

            self._compile_expr(expr.left, state)
            self._compile_expr(expr.right, state)
            code.emit(BINARY_OPCODES[expr.op], None, expr.span)
            return

        if isinstance(expr, IfExpr):
            self._compile_expr(expr.cond, state)
            j_else = code.emit(OpCode.JUMP_IF_FALSE, 0, expr.span)
            self._compile_block(expr.then_block, state)
            j_end = code.emit(OpCode.JUMP, 0, expr.span)
            code.patch_jump(j_else, len(code.instructions))
            if expr.else_branch is None:
                code.emit(OpCode.LOAD_UNIT, None, expr.span)
            elif isinstance(expr.else_branch, Block):
                self._compile_block(expr.else_branch, state)
            else:
                self._compile_expr(expr.else_branch, state)
            code.patch_jump(j_end, len(code.instructions))
            return

        if isinstance(expr, TryExpr):
            self._compile_expr(expr.expr, state)
            code.emit(OpCode.TRY_UNWRAP, None, expr.span)
            return

        if isinstance(expr, MatchExpr):
            self._compile_match(expr, state)
            return

        if isinstance(expr, CallExpr):
            self._compile_call(expr.callee, list(expr.args), state, expr.span)
            return

        if isinstance(expr, PipeOp):
            if isinstance(expr.target, CallExpr):
                self._compile_call(expr.target.callee, [expr.left, *expr.target.args], state, expr.span)
            else:
                self._compile_call(expr.target, [expr.left], state, expr.span)
            return

        raise RuntimeError(f"Unhandled expression in compiler: {type(expr).__name__}")

    def _compile_call(self, callee: Expr, args: list[Expr], state: _FnState, span: SourceSpan) -> None:
        code = state.code
        # Direct enum variant constructors (including Ok/Err) emit MAKE_VARIANT
        if (
            isinstance(callee, Ident)
            and callee.name in self.variant_infos
            and state.resolve_local_or_upvalue(callee.name) is None
            and callee.name not in self.global_slots
            and len(args) == 1
        ):
            vi = self.variant_infos[callee.name]
            self._compile_expr(args[0], state)
            code.emit(OpCode.MAKE_VARIANT, (vi.enum_name, vi.tag_index, vi.name, True), span)
            return

        self._compile_expr(callee, state)
        for arg in args:
            self._compile_expr(arg, state)
        code.emit(OpCode.CALL, len(args), span)

    def _compile_match(self, expr: MatchExpr, state: _FnState) -> None:
        code = state.code
        self._compile_expr(expr.subject, state)
        subj_slot = state.alloc_local()
        code.emit(OpCode.STORE_LOCAL, subj_slot, expr.span)

        end_jumps: list[int] = []
        for arm in expr.arms:
            state.push_scope()
            fail_jumps: list[int] = []
            try:
                self._compile_pattern(arm.pattern, subj_slot, state, fail_jumps)
                if isinstance(arm.body, Block):
                    self._compile_block(arm.body, state)
                else:
                    self._compile_expr(arm.body, state)
                end_jumps.append(code.emit(OpCode.JUMP, 0, arm.span))
            finally:
                state.pop_scope()
            next_ip = len(code.instructions)
            for j in fail_jumps:
                code.patch_jump(j, next_ip)

        # Unreachable after exhaustive type-check; emit unit fallback just in case
        code.emit(OpCode.LOAD_UNIT, None, expr.span)
        end_ip = len(code.instructions)
        for j in end_jumps:
            code.patch_jump(j, end_ip)

    def _compile_pattern(
        self,
        pat: Pattern,
        val_slot: int,
        state: _FnState,
        fail_jumps: list[int],
    ) -> None:
        code = state.code
        if isinstance(pat, WildcardPattern):
            return
        if isinstance(pat, IdentPattern):
            if pat.name in self.variant_infos and self.variant_infos[pat.name].payload_type is None:
                vi = self.variant_infos[pat.name]
                code.emit(OpCode.LOAD_LOCAL, val_slot, pat.span)
                code.emit(OpCode.CHECK_TAG, (vi.enum_name, vi.tag_index), pat.span)
                fail_jumps.append(code.emit(OpCode.JUMP_IF_FALSE, 0, pat.span))
                return
            bind_slot = state.define_local(pat.name)
            code.emit(OpCode.LOAD_LOCAL, val_slot, pat.span)
            code.emit(OpCode.STORE_LOCAL, bind_slot, pat.span)
            return
        if isinstance(pat, LiteralPattern):
            code.emit(OpCode.LOAD_LOCAL, val_slot, pat.span)
            c_idx = code.add_const(pat.value)
            code.emit(OpCode.LOAD_CONST, c_idx, pat.span)
            code.emit(OpCode.EQ, None, pat.span)
            fail_jumps.append(code.emit(OpCode.JUMP_IF_FALSE, 0, pat.span))
            return
        if isinstance(pat, VariantPattern):
            vi = self.variant_infos[pat.name]
            code.emit(OpCode.LOAD_LOCAL, val_slot, pat.span)
            code.emit(OpCode.CHECK_TAG, (vi.enum_name, vi.tag_index), pat.span)
            fail_jumps.append(code.emit(OpCode.JUMP_IF_FALSE, 0, pat.span))
            if pat.inner is not None and not isinstance(pat.inner, WildcardPattern):
                inner_slot = state.alloc_local()
                code.emit(OpCode.LOAD_LOCAL, val_slot, pat.span)
                code.emit(OpCode.UNWRAP_PAYLOAD, None, pat.span)
                code.emit(OpCode.STORE_LOCAL, inner_slot, pat.span)
                self._compile_pattern(pat.inner, inner_slot, state, fail_jumps)
            return
        raise RuntimeError(f"Unhandled pattern in compiler: {type(pat).__name__}")
