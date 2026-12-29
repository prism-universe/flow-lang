"""AST node definitions for Flow v0.1."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Union

from flow.errors import SourceSpan


# ==================== Type Annotations ====================


@dataclass(frozen=True)
class NamedTypeNode:
    name: str
    args: tuple[TypeNode, ...]
    span: SourceSpan


@dataclass(frozen=True)
class FnTypeNode:
    params: tuple[TypeNode, ...]
    ret: TypeNode
    span: SourceSpan


TypeNode = Union[NamedTypeNode, FnTypeNode]


# ==================== Declarations & Contracts ====================


@dataclass(frozen=True)
class Param:
    name: str
    type_ann: TypeNode
    span: SourceSpan


@dataclass(frozen=True)
class Contract:
    kind: str  # "require" or "ensure"
    expr: Expr
    span: SourceSpan


@dataclass(frozen=True)
class ExternFnDecl:
    name: str
    binding: str | None  # e.g. "py:math.hypot" or None for host registry
    params: tuple[Param, ...]
    ret_type: TypeNode
    contracts: tuple[Contract, ...]
    span: SourceSpan


@dataclass(frozen=True)
class FnDecl:
    name: str
    params: tuple[Param, ...]
    ret_type: TypeNode | None
    contracts: tuple[Contract, ...]
    body: Block
    span: SourceSpan


@dataclass(frozen=True)
class ImportDecl:
    path: str
    span: SourceSpan


@dataclass(frozen=True)
class FieldDef:
    name: str
    type_ann: TypeNode
    span: SourceSpan


@dataclass(frozen=True)
class VariantDef:
    name: str
    payload_type: TypeNode | None
    span: SourceSpan


@dataclass(frozen=True)
class EnumDecl:
    name: str
    type_params: tuple[str, ...]
    variants: tuple[VariantDef, ...]
    span: SourceSpan


@dataclass(frozen=True)
class TypeDecl:
    name: str
    fields: tuple[FieldDef, ...]
    span: SourceSpan


@dataclass(frozen=True)
class LetDecl:
    name: str
    type_ann: TypeNode | None
    value: Expr
    span: SourceSpan


# ==================== Expressions ====================


@dataclass(frozen=True)
class Block:
    items: tuple[Union[LetDecl, Expr], ...]
    span: SourceSpan


@dataclass(frozen=True)
class IntLit:
    value: int
    span: SourceSpan


@dataclass(frozen=True)
class FloatLit:
    value: float
    span: SourceSpan


@dataclass(frozen=True)
class StringLit:
    value: str
    span: SourceSpan


@dataclass(frozen=True)
class BoolLit:
    value: bool
    span: SourceSpan


@dataclass(frozen=True)
class UnitLit:
    span: SourceSpan


@dataclass(frozen=True)
class Ident:
    name: str
    span: SourceSpan


@dataclass(frozen=True)
class ListLit:
    elements: tuple[Expr, ...]
    span: SourceSpan


@dataclass(frozen=True)
class UnaryOp:
    op: str
    operand: Expr
    span: SourceSpan


@dataclass(frozen=True)
class BinaryOp:
    op: str
    left: Expr
    right: Expr
    span: SourceSpan


@dataclass(frozen=True)
class PipeOp:
    left: Expr
    target: Expr
    span: SourceSpan


@dataclass(frozen=True)
class CallExpr:
    callee: Expr
    args: tuple[Expr, ...]
    span: SourceSpan


@dataclass(frozen=True)
class IndexExpr:
    target: Expr
    index: Expr
    span: SourceSpan


@dataclass(frozen=True)
class FieldAccess:
    target: Expr
    field: str
    span: SourceSpan


@dataclass(frozen=True)
class TryExpr:
    expr: Expr
    span: SourceSpan


@dataclass(frozen=True)
class RecordFieldInit:
    name: str
    value: Expr
    span: SourceSpan


@dataclass(frozen=True)
class RecordLit:
    type_name: str
    fields: tuple[RecordFieldInit, ...]
    span: SourceSpan


@dataclass(frozen=True)
class WildcardPattern:
    span: SourceSpan


@dataclass(frozen=True)
class IdentPattern:
    name: str
    span: SourceSpan


@dataclass(frozen=True)
class LiteralPattern:
    value: Union[int, float, str, bool]
    span: SourceSpan


@dataclass(frozen=True)
class VariantPattern:
    name: str
    inner: Pattern | None
    span: SourceSpan


Pattern = Union[WildcardPattern, IdentPattern, LiteralPattern, VariantPattern]


@dataclass(frozen=True)
class MatchArm:
    pattern: Pattern
    body: Union[Block, Expr]
    span: SourceSpan


@dataclass(frozen=True)
class MatchExpr:
    subject: Expr
    arms: tuple[MatchArm, ...]
    span: SourceSpan


@dataclass(frozen=True)
class IfExpr:
    cond: Expr
    then_block: Block
    else_branch: Union[Block, IfExpr, None]
    span: SourceSpan


@dataclass(frozen=True)
class LambdaParam:
    name: str
    type_ann: TypeNode | None
    span: SourceSpan


@dataclass(frozen=True)
class LambdaExpr:
    params: tuple[LambdaParam, ...]
    ret_type: TypeNode | None
    body: Union[Block, Expr]
    span: SourceSpan


Expr = Union[
    IntLit,
    FloatLit,
    StringLit,
    BoolLit,
    UnitLit,
    Ident,
    ListLit,
    UnaryOp,
    BinaryOp,
    PipeOp,
    CallExpr,
    IndexExpr,
    FieldAccess,
    TryExpr,
    RecordLit,
    IfExpr,
    MatchExpr,
    LambdaExpr,
    Block,
]

TopItem = Union[ImportDecl, TypeDecl, EnumDecl, ExternFnDecl, FnDecl, LetDecl, Expr]


@dataclass(frozen=True)
class Program:
    items: tuple[TopItem, ...]
    span: SourceSpan
