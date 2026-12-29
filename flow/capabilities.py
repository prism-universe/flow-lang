"""Capability sandboxing policy and static capability manifest scanner for Flow v0.5."""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from urllib.parse import urlparse

from flow.ast_nodes import (
    BinaryOp,
    Block,
    CallExpr,
    EnumDecl,
    Expr,
    ExternFnDecl,
    FieldAccess,
    FnDecl,
    Ident,
    IfExpr,
    ImportDecl,
    IndexExpr,
    LambdaExpr,
    LetDecl,
    ListLit,
    MatchExpr,
    PipeOp,
    Program,
    RecordLit,
    TryExpr,
    TypeDecl,
    UnaryOp,
)

CAPABILITY_MAP: dict[str, str] = {
    "read_file": "fs.read",
    "write_file": "fs.write",
    "http_get": "net.http",
    "http_post": "net.http",
    "env_get": "env.read",
}


def _is_within(target_real: str, allowed_real: str) -> bool:
    """Safely check whether target_real is inside (or equal to) allowed_real."""
    try:
        return os.path.commonpath([target_real, allowed_real]) == allowed_real
    except ValueError:
        return False


def _match_any(value: str, patterns: tuple[str, ...]) -> bool:
    return any(p == "*" or fnmatch.fnmatch(value, p) for p in patterns)


@dataclass(frozen=True)
class CapabilityPolicy:
    """Runtime sandbox policy for fs, net, env, and ffi capabilities."""

    read_allowed: bool = True
    write_allowed: bool = True
    net_allowed: bool = True
    env_allowed: bool = True
    ffi_allowed: bool = True
    read_dirs: tuple[str, ...] = ()
    write_dirs: tuple[str, ...] = ()
    net_hosts: tuple[str, ...] = ()
    env_keys: tuple[str, ...] = ()
    ffi_targets: tuple[str, ...] = ()
    _canonical_read: tuple[str, ...] = field(init=False, repr=False)
    _canonical_write: tuple[str, ...] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "_canonical_read",
            tuple(os.path.realpath(d) for d in self.read_dirs),
        )
        object.__setattr__(
            self,
            "_canonical_write",
            tuple(os.path.realpath(d) for d in self.write_dirs),
        )

    @classmethod
    def allow_all(cls) -> CapabilityPolicy:
        return cls(
            read_allowed=True,
            write_allowed=True,
            net_allowed=True,
            env_allowed=True,
            ffi_allowed=True,
        )

    @classmethod
    def deny_all(cls) -> CapabilityPolicy:
        return cls(
            read_allowed=False,
            write_allowed=False,
            net_allowed=False,
            env_allowed=False,
            ffi_allowed=False,
        )

    def check_read(self, path: str) -> str | None:
        if not self.read_allowed:
            return f"Permission denied: fs.read is disabled for {path!r}"
        if self._canonical_read:
            real_target = os.path.realpath(path)
            if not any(_is_within(real_target, d) for d in self._canonical_read):
                return f"Permission denied: fs.read not allowed for {path!r}"
        return None

    def check_write(self, path: str) -> str | None:
        if not self.write_allowed:
            return f"Permission denied: fs.write is disabled for {path!r}"
        if self._canonical_write:
            real_target = os.path.realpath(path)
            if not any(_is_within(real_target, d) for d in self._canonical_write):
                return f"Permission denied: fs.write not allowed for {path!r}"
        return None

    def check_net(self, url: str) -> str | None:
        if not self.net_allowed:
            return f"Permission denied: net.http is disabled for {url!r}"
        parsed = urlparse(url)
        host = parsed.hostname or ""
        if not host:
            return f"Invalid URL (missing hostname): {url!r}"
        if self.net_hosts and not _match_any(host, self.net_hosts):
            return f"Permission denied: net.http not allowed for host {host!r}"
        return None

    def check_env(self, key: str) -> str | None:
        if not self.env_allowed:
            return f"Permission denied: env.read is disabled for {key!r}"
        if self.env_keys and not _match_any(key, self.env_keys):
            return f"Permission denied: env.read not allowed for {key!r}"
        return None

    def check_ffi(self, target: str) -> str | None:
        if not self.ffi_allowed:
            return f"Permission denied: ffi.call is disabled for {target!r}"
        if self.ffi_targets and not _match_any(target, self.ffi_targets):
            return f"Permission denied: ffi.call not allowed for {target!r}"
        return None


def collect_required_capabilities(program: Program) -> list[str]:
    """Statically scan a Program AST for calls to capability-gated builtins and extern fns."""
    caps, _ = collect_capability_details(program)
    return caps


def collect_capability_details(program: Program) -> tuple[list[str], list[str]]:
    """Return (required_capabilities, required_ffi_targets) from a Program AST."""
    caps: set[str] = set()
    ffi_targets: set[str] = set()
    extern_map: dict[str, str] = {}
    for item in program.items:
        if isinstance(item, ExternFnDecl):
            extern_map[item.name] = item.binding or f"host:{item.name}"

    def _mark_callee(name: str) -> None:
        if name in CAPABILITY_MAP:
            caps.add(CAPABILITY_MAP[name])
        elif name in extern_map:
            caps.add("ffi.call")
            ffi_targets.add(extern_map[name])

    def _visit_block(block: Block) -> None:
        for item in block.items:
            if isinstance(item, LetDecl):
                _visit_expr(item.value)
            else:
                _visit_expr(item)

    def _visit_expr(expr: Expr) -> None:
        if isinstance(expr, CallExpr):
            if isinstance(expr.callee, Ident):
                _mark_callee(expr.callee.name)
            _visit_expr(expr.callee)
            for a in expr.args:
                _visit_expr(a)
        elif isinstance(expr, PipeOp):
            _visit_expr(expr.left)
            if isinstance(expr.target, CallExpr):
                if isinstance(expr.target.callee, Ident):
                    _mark_callee(expr.target.callee.name)
                _visit_expr(expr.target.callee)
                for a in expr.target.args:
                    _visit_expr(a)
            else:
                if isinstance(expr.target, Ident):
                    _mark_callee(expr.target.name)
                _visit_expr(expr.target)
        elif isinstance(expr, BinaryOp):
            _visit_expr(expr.left)
            _visit_expr(expr.right)
        elif isinstance(expr, UnaryOp):
            _visit_expr(expr.operand)
        elif isinstance(expr, Block):
            _visit_block(expr)
        elif isinstance(expr, IfExpr):
            _visit_expr(expr.cond)
            _visit_block(expr.then_block)
            if isinstance(expr.else_branch, Block):
                _visit_block(expr.else_branch)
            elif expr.else_branch is not None:
                _visit_expr(expr.else_branch)
        elif isinstance(expr, MatchExpr):
            _visit_expr(expr.subject)
            for arm in expr.arms:
                if isinstance(arm.body, Block):
                    _visit_block(arm.body)
                else:
                    _visit_expr(arm.body)
        elif isinstance(expr, LambdaExpr):
            if isinstance(expr.body, Block):
                _visit_block(expr.body)
            else:
                _visit_expr(expr.body)
        elif isinstance(expr, ListLit):
            for el in expr.elements:
                _visit_expr(el)
        elif isinstance(expr, RecordLit):
            for f in expr.fields:
                _visit_expr(f.value)
        elif isinstance(expr, FieldAccess):
            _visit_expr(expr.target)
        elif isinstance(expr, IndexExpr):
            _visit_expr(expr.target)
            _visit_expr(expr.index)
        elif isinstance(expr, TryExpr):
            _visit_expr(expr.expr)

    for item in program.items:
        if isinstance(item, FnDecl):
            for c in item.contracts:
                _visit_expr(c.expr)
            _visit_block(item.body)
        elif isinstance(item, LetDecl):
            _visit_expr(item.value)
        elif not isinstance(item, (TypeDecl, EnumDecl, ImportDecl, ExternFnDecl)):
            _visit_expr(item)

    return sorted(caps), sorted(ffi_targets)
