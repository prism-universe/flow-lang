"""Zero-dependency static constant/contract verifier for Flow v0.2."""

from __future__ import annotations

from typing import Any

from flow.ast_nodes import (
    BinaryOp,
    Block,
    BoolLit,
    Expr,
    FieldAccess,
    FloatLit,
    FnDecl,
    Ident,
    IfExpr,
    IndexExpr,
    IntLit,
    LetDecl,
    ListLit,
    RecordLit,
    StringLit,
    UnaryOp,
)
from flow.errors import FlowError, SourceSpan


class _UnknownType:
    pass


UNKNOWN = _UnknownType()


def try_eval_static(expr: Expr, env: dict[str, Any]) -> Any:
    """Best-effort pure compile-time evaluation. Returns UNKNOWN if not statically known."""
    if isinstance(expr, (IntLit, FloatLit, StringLit, BoolLit)):
        return expr.value
    if isinstance(expr, Ident):
        return env.get(expr.name, UNKNOWN)
    if isinstance(expr, ListLit):
        vals = [try_eval_static(el, env) for el in expr.elements]
        return UNKNOWN if any(v is UNKNOWN for v in vals) else vals
    if isinstance(expr, RecordLit):
        rec: dict[str, Any] = {}
        for f in expr.fields:
            val = try_eval_static(f.value, env)
            if val is UNKNOWN:
                return UNKNOWN
            rec[f.name] = val
        return rec
    if isinstance(expr, FieldAccess):
        target = try_eval_static(expr.target, env)
        if isinstance(target, dict) and expr.field in target:
            return target[expr.field]
        return UNKNOWN
    if isinstance(expr, IndexExpr):
        target = try_eval_static(expr.target, env)
        idx = try_eval_static(expr.index, env)
        if isinstance(target, list) and isinstance(idx, int) and 0 <= idx < len(target):
            return target[idx]
        return UNKNOWN
    if isinstance(expr, UnaryOp):
        val = try_eval_static(expr.operand, env)
        if val is UNKNOWN:
            return UNKNOWN
        if expr.op == "!":
            return not val
        if expr.op == "-":
            return -val
        return UNKNOWN
    if isinstance(expr, BinaryOp):
        if expr.op == "&&":
            left = try_eval_static(expr.left, env)
            if left is False:
                return False
            right = try_eval_static(expr.right, env)
            if right is False:
                return False
            if left is True and right is True:
                return True
            return UNKNOWN
        if expr.op == "||":
            left = try_eval_static(expr.left, env)
            if left is True:
                return True
            right = try_eval_static(expr.right, env)
            if right is True:
                return True
            if left is False and right is False:
                return False
            return UNKNOWN

        left = try_eval_static(expr.left, env)
        right = try_eval_static(expr.right, env)
        if left is UNKNOWN or right is UNKNOWN:
            return UNKNOWN
        try:
            if expr.op == "+":
                return left + right
            if expr.op == "-":
                return left - right
            if expr.op == "*":
                return left * right
            if expr.op == "/":
                if right == 0:
                    return UNKNOWN
                return left // right if isinstance(left, int) else left / right
            if expr.op == "%":
                return UNKNOWN if right == 0 else left % right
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
        except Exception:
            return UNKNOWN
        return UNKNOWN
    if isinstance(expr, IfExpr):
        cond = try_eval_static(expr.cond, env)
        if cond is True:
            return try_eval_block(expr.then_block, env)
        if cond is False and expr.else_branch is not None:
            if isinstance(expr.else_branch, Block):
                return try_eval_block(expr.else_branch, env)
            return try_eval_static(expr.else_branch, env)
        return UNKNOWN
    if isinstance(expr, Block):
        return try_eval_block(expr, env)
    return UNKNOWN


def try_eval_block(block: Block, parent_env: dict[str, Any]) -> Any:
    env = dict(parent_env)
    last_val: Any = UNKNOWN
    for item in block.items:
        if isinstance(item, LetDecl):
            val = try_eval_static(item.value, env)
            if val is not UNKNOWN:
                env[item.name] = val
            last_val = UNKNOWN
        else:
            last_val = try_eval_static(item, env)
    return last_val


def verify_static_call_contracts(
    fn: FnDecl,
    args: list[Expr],
    static_env: dict[str, Any],
    call_span: SourceSpan,
) -> None:
    """Check require contracts statically when arguments fold to constants."""
    if not any(c.kind == "require" for c in fn.contracts):
        return
    call_env: dict[str, Any] = {}
    for param, arg in zip(fn.params, args):
        val = try_eval_static(arg, static_env)
        if val is not UNKNOWN:
            call_env[param.name] = val

    for contract in fn.contracts:
        if contract.kind != "require":
            continue
        ok = try_eval_static(contract.expr, call_env)
        if ok is False:
            raise FlowError(
                kind="ContractViolation",
                code="C001",
                message=f"Static contract violation: precondition failed in call to '{fn.name}'",
                span=call_span,
                hint=f"Precondition at {contract.span.file}:{contract.span.line}:{contract.span.col} is statically false for these arguments.",
            )


def verify_static_ensure_contracts(fn: FnDecl) -> None:
    """Check ensure contracts statically if the function body folds to a constant."""
    if not any(c.kind == "ensure" for c in fn.contracts):
        return
    result = try_eval_block(fn.body, {})
    if result is UNKNOWN:
        return
    env = {"result": result}
    for contract in fn.contracts:
        if contract.kind != "ensure":
            continue
        ok = try_eval_static(contract.expr, env)
        if ok is False:
            raise FlowError(
                kind="ContractViolation",
                code="C002",
                message=f"Static contract violation: postcondition in '{fn.name}' is always false (result = {result})",
                span=contract.span,
                hint="Fix the function body or weaken the 'ensure' contract.",
            )
