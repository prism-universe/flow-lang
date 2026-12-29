"""Contract-enforcing tree-walking evaluator for Flow v0.1."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, TextIO
import sys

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
from flow.capabilities import CapabilityPolicy
from flow.checker import VariantInfo, default_variant_infos
from flow.errors import FlowError, SourceSpan
from flow.interop import ExternSpec, make_extern_callable
from flow.stdlib import make_stdlib_builtins


class UnitType:
    """Singleton runtime representation of Unit."""

    def __repr__(self) -> str:
        return "()"


UNIT = UnitType()


@dataclass(frozen=True)
class RecordValue:
    type_name: str
    fields: dict[str, Any]


@dataclass(frozen=True)
class VariantValue:
    """Uniform type-erased runtime representation for all enums including Result."""

    type_name: str
    tag: int
    tag_name: str
    payload: Any


def make_result_value(is_ok: bool, value: Any) -> VariantValue:
    """Construct a Result<T, E> VariantValue (Ok=tag 0, Err=tag 1)."""
    return VariantValue("Result", 0 if is_ok else 1, "Ok" if is_ok else "Err", value)


# Backwards-compatible alias for existing tests and helpers
ResultValue = make_result_value


class _TryPropagate(Exception):
    """Internal control-flow signal for '?' early return of Err(e)."""

    def __init__(self, err_result: VariantValue) -> None:
        self.err_result = err_result


@dataclass
class FlowFunction:
    decl: FnDecl
    closure: Env


@dataclass
class FlowLambda:
    expr: LambdaExpr
    closure: Env


class Env:
    def __init__(self, parent: Env | None = None) -> None:
        self.parent = parent
        self.values: dict[str, Any] = {}

    def define(self, name: str, val: Any) -> None:
        self.values[name] = val

    def lookup(self, name: str) -> Any:
        if name in self.values:
            return self.values[name]
        if self.parent is not None:
            return self.parent.lookup(name)
        raise KeyError(name)


def format_value(val: Any) -> str:
    if val is UNIT:
        return "()"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, VariantValue):
        if val.payload is UNIT:
            return val.tag_name
        return f"{val.tag_name}({format_value(val.payload)})"
    if isinstance(val, RecordValue):
        inner = ", ".join(f"{k}: {format_value(v)}" for k, v in val.fields.items())
        return f"{val.type_name} {{ {inner} }}"
    if isinstance(val, list):
        return "[" + ", ".join(format_value(v) for v in val) + "]"
    return str(val)


class Evaluator:
    """Executes type-checked Flow programs with runtime contract checks."""

    def __init__(
        self,
        stdout: TextIO | None = None,
        variant_infos: dict[str, VariantInfo] | None = None,
        policy: CapabilityPolicy | None = None,
        extern_specs: dict[str, ExternSpec] | None = None,
        record_fields: dict[str, dict[str, Any]] | None = None,
        host_fns: dict[str, Callable[..., Any]] | None = None,
    ) -> None:
        self.stdout = stdout or sys.stdout
        self.variant_infos = variant_infos if variant_infos is not None else default_variant_infos()
        self.policy = policy or CapabilityPolicy.allow_all()
        self.extern_specs = extern_specs or {}
        self.record_fields = record_fields or {}
        self.host_fns = host_fns or {}
        self.global_env = Env()
        self._register_builtins()

    def _register_builtins(self) -> None:
        def b_print(args: list[Any], span: SourceSpan) -> Any:
            print(format_value(args[0]), file=self.stdout)
            return UNIT

        def b_str(args: list[Any], span: SourceSpan) -> str:
            return format_value(args[0])

        def b_len(args: list[Any], span: SourceSpan) -> int:
            return len(args[0])

        def b_range(args: list[Any], span: SourceSpan) -> list[int]:
            return list(range(args[0], args[1]))

        def b_push(args: list[Any], span: SourceSpan) -> list[Any]:
            return [*args[0], args[1]]

        def b_concat(args: list[Any], span: SourceSpan) -> list[Any]:
            return [*args[0], *args[1]]

        def b_map(args: list[Any], span: SourceSpan) -> list[Any]:
            xs, fn = args
            return [self._invoke(fn, [item], span) for item in xs]

        def b_filter(args: list[Any], span: SourceSpan) -> list[Any]:
            xs, pred = args
            return [item for item in xs if self._invoke(pred, [item], span)]

        def b_reduce(args: list[Any], span: SourceSpan) -> Any:
            xs, acc, fn = args
            for item in xs:
                acc = self._invoke(fn, [acc, item], span)
            return acc

        def b_assert(args: list[Any], span: SourceSpan) -> Any:
            cond, msg = args
            if not cond:
                raise FlowError(
                    kind="AssertionError",
                    code="R003",
                    message=f"Assertion failed: {msg}",
                    span=span,
                )
            return UNIT

        def b_variant_ctor(vi: VariantInfo) -> Callable[[list[Any], SourceSpan], VariantValue]:
            return lambda args, span: VariantValue(vi.enum_name, vi.tag_index, vi.name, args[0])

        builtins: dict[str, Callable[[list[Any], SourceSpan], Any]] = {
            "print": b_print,
            "str": b_str,
            "len": b_len,
            "len_str": b_len,
            "range": b_range,
            "push": b_push,
            "concat": b_concat,
            "map": b_map,
            "filter": b_filter,
            "reduce": b_reduce,
            "assert": b_assert,
            **make_stdlib_builtins(UNIT, make_result_value, self.policy, self._invoke),
        }
        for name, vi in self.variant_infos.items():
            if vi.payload_type is None:
                self.global_env.define(name, VariantValue(vi.enum_name, vi.tag_index, vi.name, UNIT))
            else:
                self.global_env.define(name, b_variant_ctor(vi))
        for name, fn in builtins.items():
            self.global_env.define(name, fn)

    def run(self, program: Program) -> Any:
        # Register all top-level functions & extern wrappers first for mutual/forward recursion
        for item in program.items:
            if isinstance(item, FnDecl):
                self.global_env.define(item.name, FlowFunction(item, self.global_env))
            elif isinstance(item, ExternFnDecl):
                spec = self.extern_specs[item.name]
                adapter = make_extern_callable(
                    spec,
                    self.record_fields,
                    UNIT,
                    RecordValue,
                    VariantValue,
                    make_result_value,
                    self.policy,
                    self.host_fns,
                )
                self.global_env.define(item.name, self._wrap_extern_contracts(item, adapter))

        top_env = self.global_env
        last_val: Any = UNIT
        for item in program.items:
            if isinstance(item, (FnDecl, TypeDecl, EnumDecl, ImportDecl, ExternFnDecl)):
                continue
            if isinstance(item, LetDecl):
                val = self._eval_expr(item.value, top_env)
                if item.name in top_env.values:
                    top_env = Env(top_env)
                top_env.define(item.name, val)
                last_val = UNIT
            else:
                last_val = self._eval_expr(item, top_env)
        return last_val

    def _wrap_extern_contracts(
        self,
        decl: ExternFnDecl,
        adapter: Callable[[list[Any], SourceSpan], Any],
    ) -> Callable[[list[Any], SourceSpan], Any]:
        def _wrapped(args: list[Any], call_span: SourceSpan) -> Any:
            fn_env = Env(self.global_env)
            for param, arg in zip(decl.params, args):
                fn_env.define(param.name, arg)
            for contract in decl.contracts:
                if contract.kind == "require":
                    if not self._eval_expr(contract.expr, fn_env):
                        raise FlowError(
                            "ContractViolation",
                            "C001",
                            f"Precondition failed in '{decl.name}' (called at {call_span.file}:{call_span.line}:{call_span.col})",
                            contract.span,
                            hint="Caller violated a 'require' contract.",
                        )
            result = adapter(args, call_span)
            for contract in decl.contracts:
                if contract.kind == "ensure":
                    ens_env = Env(fn_env)
                    ens_env.define("result", result)
                    if not self._eval_expr(contract.expr, ens_env):
                        raise FlowError(
                            "ContractViolation",
                            "C002",
                            f"Postcondition failed in '{decl.name}' (result = {format_value(result)})",
                            contract.span,
                            hint="Extern function return value violated an 'ensure' contract.",
                        )
            return result

        return _wrapped

    def _eval_block(self, block: Block, parent_env: Env) -> Any:
        env = Env(parent_env)
        last_val: Any = UNIT
        for item in block.items:
            if isinstance(item, LetDecl):
                val = self._eval_expr(item.value, env)
                if item.name in env.values:
                    env = Env(env)
                env.define(item.name, val)
                last_val = UNIT
            else:
                last_val = self._eval_expr(item, env)
        return last_val

    def _eval_expr(self, expr: Expr, env: Env) -> Any:
        if isinstance(expr, (IntLit, FloatLit, StringLit, BoolLit)):
            return expr.value
        if isinstance(expr, UnitLit):
            return UNIT
        if isinstance(expr, Ident):
            return env.lookup(expr.name)
        if isinstance(expr, ListLit):
            return [self._eval_expr(el, env) for el in expr.elements]
        if isinstance(expr, LambdaExpr):
            return FlowLambda(expr, env)
        if isinstance(expr, Block):
            return self._eval_block(expr, env)

        if isinstance(expr, UnaryOp):
            val = self._eval_expr(expr.operand, env)
            if expr.op == "!":
                return not val
            if expr.op == "-":
                return -val

        if isinstance(expr, BinaryOp):
            if expr.op == "&&":
                left = self._eval_expr(expr.left, env)
                return bool(self._eval_expr(expr.right, env)) if left else False
            if expr.op == "||":
                left = self._eval_expr(expr.left, env)
                return True if left else bool(self._eval_expr(expr.right, env))

            left = self._eval_expr(expr.left, env)
            right = self._eval_expr(expr.right, env)
            if expr.op == "+":
                return left + right
            if expr.op == "-":
                return left - right
            if expr.op == "*":
                return left * right
            if expr.op == "/":
                if right == 0:
                    raise FlowError("RuntimeError", "R001", "Division by zero", expr.span)
                return left // right if isinstance(left, int) else left / right
            if expr.op == "%":
                if right == 0:
                    raise FlowError("RuntimeError", "R001", "Modulo by zero", expr.span)
                return left % right
            if expr.op == "==":
                return left == right
            if expr.op == "!=":
                return left != right
            if expr.op == "<":
                return left < right
            if expr.op == "<=":
                return left <= right
            if expr.op == ">":
                return left > right
            if expr.op == ">=":
                return left >= right

        if isinstance(expr, IfExpr):
            cond = self._eval_expr(expr.cond, env)
            if cond:
                return self._eval_block(expr.then_block, env)
            if expr.else_branch is None:
                return UNIT
            if isinstance(expr.else_branch, Block):
                return self._eval_block(expr.else_branch, env)
            return self._eval_expr(expr.else_branch, env)

        if isinstance(expr, IndexExpr):
            target = self._eval_expr(expr.target, env)
            idx = self._eval_expr(expr.index, env)
            if idx < 0 or idx >= len(target):
                raise FlowError(
                    "RuntimeError",
                    "R002",
                    f"List index {idx} out of bounds for length {len(target)}",
                    expr.span,
                )
            return target[idx]

        if isinstance(expr, CallExpr):
            callee = self._eval_expr(expr.callee, env)
            args = [self._eval_expr(a, env) for a in expr.args]
            return self._invoke(callee, args, expr.span)

        if isinstance(expr, PipeOp):
            left_val = self._eval_expr(expr.left, env)
            if isinstance(expr.target, CallExpr):
                callee = self._eval_expr(expr.target.callee, env)
                rest_args = [self._eval_expr(a, env) for a in expr.target.args]
                return self._invoke(callee, [left_val, *rest_args], expr.span)
            callee = self._eval_expr(expr.target, env)
            return self._invoke(callee, [left_val], expr.span)

        if isinstance(expr, RecordLit):
            fields = {f.name: self._eval_expr(f.value, env) for f in expr.fields}
            return RecordValue(expr.type_name, fields)

        if isinstance(expr, FieldAccess):
            rec = self._eval_expr(expr.target, env)
            return rec.fields[expr.field]

        if isinstance(expr, TryExpr):
            res = self._eval_expr(expr.expr, env)
            if isinstance(res, VariantValue) and res.tag == 0:
                return res.payload
            raise _TryPropagate(res)

        if isinstance(expr, MatchExpr):
            subj = self._eval_expr(expr.subject, env)
            for arm in expr.arms:
                arm_env = Env(env)
                if self._match_pattern(arm.pattern, subj, arm_env):
                    if isinstance(arm.body, Block):
                        return self._eval_block(arm.body, arm_env)
                    return self._eval_expr(arm.body, arm_env)
            raise FlowError("RuntimeError", "R004", "Non-exhaustive match at runtime", expr.span)

        raise FlowError("RuntimeError", "R999", "Unhandled expression in evaluator", expr.span)

    def _match_pattern(self, pat: Pattern, val: Any, env: Env) -> bool:
        if isinstance(pat, WildcardPattern):
            return True
        if isinstance(pat, IdentPattern):
            if (
                isinstance(val, VariantValue)
                and pat.name in self.variant_infos
                and self.variant_infos[pat.name].enum_name == val.type_name
                and self.variant_infos[pat.name].payload_type is None
            ):
                return val.tag == self.variant_infos[pat.name].tag_index
            env.define(pat.name, val)
            return True
        if isinstance(pat, LiteralPattern):
            return type(pat.value) is type(val) and pat.value == val
        if isinstance(pat, VariantPattern):
            if not isinstance(val, VariantValue):
                return False
            if val.tag_name != pat.name:
                return False
            if pat.inner is None:
                return True
            return self._match_pattern(pat.inner, val.payload, env)
        return False

    def _invoke(self, fn_val: Any, args: list[Any], call_span: SourceSpan) -> Any:
        if callable(fn_val):
            return fn_val(args, call_span)

        if isinstance(fn_val, FlowLambda):
            lam_env = Env(fn_val.closure)
            for param, arg in zip(fn_val.expr.params, args):
                lam_env.define(param.name, arg)
            try:
                if isinstance(fn_val.expr.body, Block):
                    return self._eval_block(fn_val.expr.body, lam_env)
                return self._eval_expr(fn_val.expr.body, lam_env)
            except _TryPropagate as prop:
                return prop.err_result

        if isinstance(fn_val, FlowFunction):
            decl = fn_val.decl
            fn_env = Env(fn_val.closure)
            for param, arg in zip(decl.params, args):
                fn_env.define(param.name, arg)

            for contract in decl.contracts:
                if contract.kind == "require":
                    ok = self._eval_expr(contract.expr, fn_env)
                    if not ok:
                        raise FlowError(
                            "ContractViolation",
                            "C001",
                            f"Precondition failed in '{decl.name}' (called at {call_span.file}:{call_span.line}:{call_span.col})",
                            contract.span,
                            hint="Caller violated a 'require' contract.",
                        )

            try:
                result = self._eval_block(decl.body, fn_env)
            except _TryPropagate as prop:
                result = prop.err_result

            for contract in decl.contracts:
                if contract.kind == "ensure":
                    ens_env = Env(fn_env)
                    ens_env.define("result", result)
                    ok = self._eval_expr(contract.expr, ens_env)
                    if not ok:
                        raise FlowError(
                            "ContractViolation",
                            "C002",
                            f"Postcondition failed in '{decl.name}' (result = {format_value(result)})",
                            contract.span,
                            hint="Function return value violated an 'ensure' contract.",
                        )
            return result

        raise FlowError("RuntimeError", "R999", "Attempted to call non-function value", call_span)
