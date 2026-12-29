"""Typed foreign-language interop bridge (`extern fn`) for Flow v0.5."""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Any, Callable

from flow.capabilities import CapabilityPolicy
from flow.errors import FlowError, SourceSpan
from flow.types import (
    T_BOOL,
    T_FLOAT,
    T_INT,
    T_STRING,
    T_UNIT,
    EnumType,
    FlowType,
    ListType,
    RecordType,
)


@dataclass(frozen=True)
class ExternSpec:
    """Resolved type contract metadata for an extern fn boundary."""

    name: str
    binding: str | None  # "py:module.func" or None (host registry)
    param_names: tuple[str, ...]
    param_types: tuple[FlowType, ...]
    ret_type: FlowType
    span: SourceSpan

    @property
    def target_id(self) -> str:
        return self.binding or f"host:{self.name}"

    @property
    def returns_result_str(self) -> bool:
        return (
            isinstance(self.ret_type, EnumType)
            and self.ret_type.name == "Result"
            and len(self.ret_type.type_args) == 2
            and self.ret_type.type_args[1] == T_STRING
        )


def _to_host_value(val: Any, unit: Any, record_cls: type[Any], variant_cls: type[Any]) -> Any:
    """Convert a Flow runtime value into a plain Python value for host functions."""
    if val is unit:
        return None
    if isinstance(val, list):
        return [_to_host_value(el, unit, record_cls, variant_cls) for el in val]
    if isinstance(val, record_cls):
        return {k: _to_host_value(v, unit, record_cls, variant_cls) for k, v in val.fields.items()}
    if isinstance(val, variant_cls):
        return {
            "__enum__": val.type_name,
            "tag": val.tag_name,
            "payload": _to_host_value(val.payload, unit, record_cls, variant_cls),
        }
    return val


def _validate_from_host(
    val: Any,
    expected: FlowType,
    record_fields: dict[str, dict[str, FlowType]],
    unit: Any,
    record_cls: type[Any],
    span: SourceSpan,
    fn_name: str,
    path: str = "return",
) -> Any:
    """Recursively validate and convert a host Python return value to a Flow type.

    Explicitly checks `bool` before `int` because Python's `bool` subclasses `int`.
    """
    if expected == T_UNIT:
        if val is None or val is unit:
            return unit
        raise FlowError("RuntimeError", "R006", f"Extern '{fn_name}' {path}: expected Unit (None), got {type(val).__name__}", span)

    if expected == T_BOOL:
        if type(val) is bool:
            return val
        raise FlowError("RuntimeError", "R006", f"Extern '{fn_name}' {path}: expected Bool, got {type(val).__name__}", span)

    if expected == T_INT:
        if type(val) is bool or type(val) is not int:
            raise FlowError("RuntimeError", "R006", f"Extern '{fn_name}' {path}: expected Int, got {type(val).__name__}", span)
        return val

    if expected == T_FLOAT:
        if type(val) is bool or type(val) not in (int, float):
            raise FlowError("RuntimeError", "R006", f"Extern '{fn_name}' {path}: expected Float, got {type(val).__name__}", span)
        return float(val)

    if expected == T_STRING:
        if type(val) is not str:
            raise FlowError("RuntimeError", "R006", f"Extern '{fn_name}' {path}: expected String, got {type(val).__name__}", span)
        return val

    if isinstance(expected, ListType):
        if type(val) is not list:
            raise FlowError("RuntimeError", "R006", f"Extern '{fn_name}' {path}: expected List, got {type(val).__name__}", span)
        return [
            _validate_from_host(el, expected.elem, record_fields, unit, record_cls, span, fn_name, f"{path}[{i}]")
            for i, el in enumerate(val)
        ]

    if isinstance(expected, RecordType):
        if isinstance(val, record_cls) and val.type_name == expected.name:
            src_dict = val.fields
        elif type(val) is dict:
            src_dict = val
        else:
            raise FlowError(
                "RuntimeError",
                "R006",
                f"Extern '{fn_name}' {path}: expected record '{expected.name}' (dict), got {type(val).__name__}",
                span,
            )
        fmap = record_fields[expected.name]
        converted: dict[str, Any] = {}
        for fname, ftype in fmap.items():
            if fname not in src_dict:
                raise FlowError(
                    "RuntimeError",
                    "R006",
                    f"Extern '{fn_name}' {path}: missing field '{fname}' for record '{expected.name}'",
                    span,
                )
            converted[fname] = _validate_from_host(
                src_dict[fname], ftype, record_fields, unit, record_cls, span, fn_name, f"{path}.{fname}"
            )
        return record_cls(expected.name, converted)

    raise FlowError("RuntimeError", "R006", f"Extern '{fn_name}' {path}: unsupported return type {expected}", span)


def _resolve_python_binding(binding: str, span: SourceSpan) -> Callable[..., Any]:
    if not binding.startswith("py:"):
        raise FlowError("RuntimeError", "R006", f"Unsupported extern binding scheme: {binding!r}", span, hint="Use 'py:module.func'.")
    dotted = binding[3:]
    if "." not in dotted:
        raise FlowError("RuntimeError", "R006", f"Invalid Python extern binding: {binding!r}", span, hint="Expected format 'py:module.func'.")
    mod_name, attr_path = dotted.split(".", 1)
    try:
        obj: Any = importlib.import_module(mod_name)
        for part in attr_path.split("."):
            obj = getattr(obj, part)
    except Exception as exc:
        raise FlowError("RuntimeError", "R006", f"Failed to resolve extern binding {binding!r}: {exc}", span)
    if not callable(obj):
        raise FlowError("RuntimeError", "R006", f"Extern binding {binding!r} is not callable", span)
    return obj


def make_extern_callable(
    spec: ExternSpec,
    record_fields: dict[str, dict[str, FlowType]],
    unit: Any,
    record_cls: type[Any],
    variant_cls: type[Any],
    result_fn: Callable[[bool, Any], Any],
    policy: CapabilityPolicy,
    host_fns: dict[str, Callable[..., Any]] | None = None,
) -> Callable[[list[Any], SourceSpan], Any]:
    """Build a capability-checked, runtime-type-validated adapter for an extern fn."""
    registry = host_fns or {}
    cached_fn: list[Callable[..., Any]] = []

    def _fail(msg: str, span: SourceSpan) -> Any:
        if spec.returns_result_str:
            return result_fn(False, msg)
        raise FlowError("RuntimeError", "R006", msg, span)

    def _adapter(args: list[Any], call_span: SourceSpan) -> Any:
        denied = policy.check_ffi(spec.target_id)
        if denied is not None:
            return _fail(denied, call_span)

        if not cached_fn:
            if spec.binding is None:
                if spec.name not in registry:
                    return _fail(f"Host function '{spec.name}' is not registered", call_span)
                cached_fn.append(registry[spec.name])
            else:
                try:
                    cached_fn.append(_resolve_python_binding(spec.binding, spec.span))
                except FlowError as exc:
                    return _fail(exc.message, call_span)

        fn = cached_fn[0]
        host_args = [_to_host_value(a, unit, record_cls, variant_cls) for a in args]
        try:
            raw_ret = fn(*host_args)
        except Exception as exc:
            return _fail(f"Host error in '{spec.name}': {exc}", call_span)

        # If declared return type is Result<T, String>, accept either a pre-built VariantValue
        # or wrap a raw validated T into Ok(T)!
        if spec.returns_result_str:
            assert isinstance(spec.ret_type, EnumType)
            ok_ty = spec.ret_type.type_args[0]
            if isinstance(raw_ret, variant_cls) and raw_ret.type_name == "Result":
                if raw_ret.tag == 1:
                    if type(raw_ret.payload) is not str:
                        return _fail(f"Extern '{spec.name}' Err payload must be String", call_span)
                    return raw_ret
                try:
                    validated = _validate_from_host(raw_ret.payload, ok_ty, record_fields, unit, record_cls, call_span, spec.name)
                except FlowError as exc:
                    return result_fn(False, exc.message)
                return result_fn(True, validated)
            try:
                validated = _validate_from_host(raw_ret, ok_ty, record_fields, unit, record_cls, call_span, spec.name)
            except FlowError as exc:
                return result_fn(False, exc.message)
            return result_fn(True, validated)

        return _validate_from_host(raw_ret, spec.ret_type, record_fields, unit, record_cls, call_span, spec.name)

    return _adapter
