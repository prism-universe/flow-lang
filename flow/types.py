"""Static type representations for Flow v0.1."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Union


@dataclass(frozen=True)
class PrimitiveType:
    name: str

    def __str__(self) -> str:
        return self.name


@dataclass(frozen=True)
class ListType:
    elem: FlowType

    def __str__(self) -> str:
        return f"List<{self.elem}>"


@dataclass(frozen=True)
class EnumType:
    """Instantiated generic or concrete enum type (e.g. Option<Int>, JsonValue, Result<Int, String>)."""

    name: str
    type_args: tuple[FlowType, ...] = ()

    def __str__(self) -> str:
        if not self.type_args:
            return self.name
        args = ", ".join(str(a) for a in self.type_args)
        return f"{self.name}<{args}>"


def ResultType(ok: FlowType, err: FlowType) -> EnumType:
    """Result<T, E> is simply the built-in generic EnumType('Result', (T, E))."""
    return EnumType("Result", (ok, err))


@dataclass(frozen=True)
class RecordType:
    name: str

    def __str__(self) -> str:
        return self.name


@dataclass(frozen=True)
class FnType:
    params: tuple[FlowType, ...]
    ret: FlowType

    def __str__(self) -> str:
        ps = ", ".join(str(p) for p in self.params)
        return f"({ps}) -> {self.ret}"


@dataclass(frozen=True)
class TypeVar:
    name: str

    def __str__(self) -> str:
        return self.name


FlowType = Union[PrimitiveType, ListType, EnumType, RecordType, FnType, TypeVar]

T_INT = PrimitiveType("Int")
T_FLOAT = PrimitiveType("Float")
T_STRING = PrimitiveType("String")
T_BOOL = PrimitiveType("Bool")
T_UNIT = PrimitiveType("Unit")


def substitute_type(ty: FlowType, mapping: dict[str, FlowType]) -> FlowType:
    """Substitute TypeVars in ty using mapping."""
    if isinstance(ty, TypeVar):
        return mapping.get(ty.name, ty)
    if isinstance(ty, ListType):
        return ListType(substitute_type(ty.elem, mapping))
    if isinstance(ty, EnumType):
        return EnumType(ty.name, tuple(substitute_type(a, mapping) for a in ty.type_args))
    if isinstance(ty, FnType):
        return FnType(
            tuple(substitute_type(p, mapping) for p in ty.params),
            substitute_type(ty.ret, mapping),
        )
    return ty
