"""Static type checker and contract validator for Flow v0.1."""

from __future__ import annotations

from dataclasses import dataclass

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
    FnTypeNode,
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
    NamedTypeNode,
    Pattern,
    PipeOp,
    Program,
    RecordLit,
    StringLit,
    TryExpr,
    TypeDecl,
    TypeNode,
    UnaryOp,
    UnitLit,
    VariantPattern,
    WildcardPattern,
)
from flow.contracts import (
    UNKNOWN,
    try_eval_static,
    verify_static_call_contracts,
    verify_static_ensure_contracts,
)
from flow.errors import FlowError, SourceSpan
from flow.interop import ExternSpec
from flow.stdlib import LEGACY_GLOBAL_STDLIB, STD_MODULES
from flow.types import (
    T_BOOL,
    T_FLOAT,
    T_INT,
    T_STRING,
    T_UNIT,
    EnumType,
    FlowType,
    FnType,
    ListType,
    RecordType,
    ResultType,
    TypeVar,
    substitute_type,
)


@dataclass(frozen=True)
class VariantInfo:
    enum_name: str
    tag_index: int
    name: str
    payload_type: FlowType | None


@dataclass(frozen=True)
class EnumInfo:
    name: str
    type_params: tuple[str, ...]
    variants: tuple[VariantInfo, ...]
    variant_map: dict[str, VariantInfo]


def builtin_result_enum() -> EnumInfo:
    ok_v = VariantInfo("Result", 0, "Ok", TypeVar("T"))
    err_v = VariantInfo("Result", 1, "Err", TypeVar("E"))
    return EnumInfo("Result", ("T", "E"), (ok_v, err_v), {"Ok": ok_v, "Err": err_v})


def default_variant_infos() -> dict[str, VariantInfo]:
    return dict(builtin_result_enum().variant_map)


@dataclass(frozen=True)
class BuiltinSig:
    params: tuple[FlowType, ...]
    ret: FlowType
    type_params: tuple[str, ...] = ()


BUILTIN_SIGS: dict[str, BuiltinSig] = {
    "print": BuiltinSig((TypeVar("A"),), T_UNIT, ("A",)),
    "str": BuiltinSig((TypeVar("A"),), T_STRING, ("A",)),
    "len": BuiltinSig((ListType(TypeVar("A")),), T_INT, ("A",)),
    "len_str": BuiltinSig((T_STRING,), T_INT),
    "range": BuiltinSig((T_INT, T_INT), ListType(T_INT)),
    "push": BuiltinSig((ListType(TypeVar("A")), TypeVar("A")), ListType(TypeVar("A")), ("A",)),
    "concat": BuiltinSig((ListType(TypeVar("A")), ListType(TypeVar("A"))), ListType(TypeVar("A")), ("A",)),
    "map": BuiltinSig(
        (ListType(TypeVar("A")), FnType((TypeVar("A"),), TypeVar("B"))),
        ListType(TypeVar("B")),
        ("A", "B"),
    ),
    "filter": BuiltinSig(
        (ListType(TypeVar("A")), FnType((TypeVar("A"),), T_BOOL)),
        ListType(TypeVar("A")),
        ("A",),
    ),
    "reduce": BuiltinSig(
        (ListType(TypeVar("A")), TypeVar("B"), FnType((TypeVar("B"), TypeVar("A")), TypeVar("B"))),
        TypeVar("B"),
        ("A", "B"),
    ),
    "assert": BuiltinSig((T_BOOL, T_STRING), T_UNIT),
    # File I/O
    "read_file": BuiltinSig((T_STRING,), ResultType(T_STRING, T_STRING)),
    "write_file": BuiltinSig((T_STRING, T_STRING), ResultType(T_UNIT, T_STRING)),
    # String helpers
    "split": BuiltinSig((T_STRING, T_STRING), ListType(T_STRING)),
    "join": BuiltinSig((ListType(T_STRING), T_STRING), T_STRING),
    "trim": BuiltinSig((T_STRING,), T_STRING),
    "starts_with": BuiltinSig((T_STRING, T_STRING), T_BOOL),
    "contains": BuiltinSig((T_STRING, T_STRING), T_BOOL),
    "to_int": BuiltinSig((T_STRING,), ResultType(T_INT, T_STRING)),
    "to_float": BuiltinSig((T_STRING,), ResultType(T_FLOAT, T_STRING)),
    # Typed JSON helpers
    "json_valid": BuiltinSig((T_STRING,), T_BOOL),
    "json_get_str": BuiltinSig((T_STRING, T_STRING), ResultType(T_STRING, T_STRING)),
    "json_get_int": BuiltinSig((T_STRING, T_STRING), ResultType(T_INT, T_STRING)),
    "json_get_float": BuiltinSig((T_STRING, T_STRING), ResultType(T_FLOAT, T_STRING)),
    "json_get_bool": BuiltinSig((T_STRING, T_STRING), ResultType(T_BOOL, T_STRING)),
    # Extended std/str
    "replace": BuiltinSig((T_STRING, T_STRING, T_STRING), T_STRING),
    "to_upper": BuiltinSig((T_STRING,), T_STRING),
    "to_lower": BuiltinSig((T_STRING,), T_STRING),
    # std/math
    "abs_int": BuiltinSig((T_INT,), T_INT),
    "abs_float": BuiltinSig((T_FLOAT,), T_FLOAT),
    "min_int": BuiltinSig((T_INT, T_INT), T_INT),
    "max_int": BuiltinSig((T_INT, T_INT), T_INT),
    "sqrt": BuiltinSig((T_FLOAT,), ResultType(T_FLOAT, T_STRING)),
    "pow": BuiltinSig((T_FLOAT, T_FLOAT), T_FLOAT),
    "floor": BuiltinSig((T_FLOAT,), T_INT),
    "ceil": BuiltinSig((T_FLOAT,), T_INT),
    "round": BuiltinSig((T_FLOAT,), T_INT),
    # std/list
    "sort_int": BuiltinSig((ListType(T_INT),), ListType(T_INT)),
    "sort_str": BuiltinSig((ListType(T_STRING),), ListType(T_STRING)),
    "reverse": BuiltinSig((ListType(TypeVar("A")),), ListType(TypeVar("A")), ("A",)),
    "take": BuiltinSig((ListType(TypeVar("A")), T_INT), ListType(TypeVar("A")), ("A",)),
    "drop": BuiltinSig((ListType(TypeVar("A")), T_INT), ListType(TypeVar("A")), ("A",)),
    "unique_int": BuiltinSig((ListType(T_INT),), ListType(T_INT)),
    "unique_str": BuiltinSig((ListType(T_STRING),), ListType(T_STRING)),
    "any": BuiltinSig(
        (ListType(TypeVar("A")), FnType((TypeVar("A"),), T_BOOL)),
        T_BOOL,
        ("A",),
    ),
    "all": BuiltinSig(
        (ListType(TypeVar("A")), FnType((TypeVar("A"),), T_BOOL)),
        T_BOOL,
        ("A",),
    ),
    # std/regex
    "regex_match": BuiltinSig((T_STRING, T_STRING), T_BOOL),
    "regex_find_all": BuiltinSig((T_STRING, T_STRING), ListType(T_STRING)),
    "regex_replace": BuiltinSig((T_STRING, T_STRING, T_STRING), T_STRING),
    # std/hash & std/time
    "sha256": BuiltinSig((T_STRING,), T_STRING),
    "unix_time_ms": BuiltinSig((), T_INT),
    # std/csv
    "csv_parse": BuiltinSig((T_STRING,), ResultType(ListType(ListType(T_STRING)), T_STRING)),
    # std/env & std/http
    "env_get": BuiltinSig((T_STRING,), ResultType(T_STRING, T_STRING)),
    "http_get": BuiltinSig((T_STRING,), ResultType(T_STRING, T_STRING)),
    "http_post": BuiltinSig((T_STRING, T_STRING, T_STRING), ResultType(T_STRING, T_STRING)),
}

CORE_BUILTINS = {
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
    *LEGACY_GLOBAL_STDLIB,
}


class TypeEnv:
    def __init__(self, parent: TypeEnv | None = None) -> None:
        self.parent = parent
        self.bindings: dict[str, FlowType] = {}

    def define(self, name: str, ty: FlowType) -> None:
        self.bindings[name] = ty

    def lookup(self, name: str) -> FlowType | None:
        if name in self.bindings:
            return self.bindings[name]
        if self.parent is not None:
            return self.parent.lookup(name)
        return None


def resolve_type_node(
    node: TypeNode,
    record_types: dict[str, RecordType] | None = None,
    enum_defs: dict[str, EnumInfo] | None = None,
    type_param_scope: set[str] | None = None,
) -> FlowType:
    if isinstance(node, NamedTypeNode):
        if type_param_scope and node.name in type_param_scope and not node.args:
            return TypeVar(node.name)
        if node.name == "Int":
            if node.args:
                raise FlowError("TypeError", "T003", "Type 'Int' takes no type arguments", node.span)
            return T_INT
        if node.name == "Float":
            if node.args:
                raise FlowError("TypeError", "T003", "Type 'Float' takes no type arguments", node.span)
            return T_FLOAT
        if node.name == "String":
            if node.args:
                raise FlowError("TypeError", "T003", "Type 'String' takes no type arguments", node.span)
            return T_STRING
        if node.name == "Bool":
            if node.args:
                raise FlowError("TypeError", "T003", "Type 'Bool' takes no type arguments", node.span)
            return T_BOOL
        if node.name == "Unit":
            if node.args:
                raise FlowError("TypeError", "T003", "Type 'Unit' takes no type arguments", node.span)
            return T_UNIT
        if node.name == "List":
            if len(node.args) != 1:
                raise FlowError("TypeError", "T003", f"Type 'List' expects 1 type argument, got {len(node.args)}", node.span)
            return ListType(resolve_type_node(node.args[0], record_types, enum_defs, type_param_scope))
        if enum_defs and node.name in enum_defs:
            edef = enum_defs[node.name]
            if len(node.args) != len(edef.type_params):
                raise FlowError(
                    "TypeError",
                    "T003",
                    f"Type '{node.name}' expects {len(edef.type_params)} type argument(s), got {len(node.args)}",
                    node.span,
                )
            resolved_args = tuple(
                resolve_type_node(a, record_types, enum_defs, type_param_scope) for a in node.args
            )
            return EnumType(node.name, resolved_args)
        if record_types and node.name in record_types:
            if node.args:
                raise FlowError("TypeError", "T003", f"Record type '{node.name}' takes no type arguments", node.span)
            return record_types[node.name]
        raise FlowError("TypeError", "T001", f"Unknown type {node.name!r}", node.span)
    if isinstance(node, FnTypeNode):
        return FnType(
            tuple(resolve_type_node(p, record_types, enum_defs, type_param_scope) for p in node.params),
            resolve_type_node(node.ret, record_types, enum_defs, type_param_scope),
        )
    raise FlowError("TypeError", "T001", "Unsupported type annotation", node.span)


def _match_type_vars(pattern: FlowType, actual: FlowType, mapping: dict[str, FlowType], span: SourceSpan) -> None:
    if isinstance(pattern, TypeVar):
        if pattern.name in mapping:
            if mapping[pattern.name] != actual:
                raise FlowError(
                    "TypeError",
                    "T002",
                    f"Type mismatch: expected {mapping[pattern.name]}, got {actual}",
                    span,
                )
        else:
            mapping[pattern.name] = actual
        return
    if isinstance(pattern, ListType) and isinstance(actual, ListType):
        _match_type_vars(pattern.elem, actual.elem, mapping, span)
        return
    if isinstance(pattern, EnumType) and isinstance(actual, EnumType):
        if pattern.name != actual.name or len(pattern.type_args) != len(actual.type_args):
            raise FlowError("TypeError", "T002", f"Type mismatch: expected {pattern}, got {actual}", span)
        for pa, aa in zip(pattern.type_args, actual.type_args):
            _match_type_vars(pa, aa, mapping, span)
        return
    if isinstance(pattern, FnType) and isinstance(actual, FnType):
        if len(pattern.params) != len(actual.params):
            raise FlowError(
                "TypeError",
                "T003",
                f"Expected function with {len(pattern.params)} parameter(s), got {len(actual.params)}",
                span,
            )
        for pp, ap in zip(pattern.params, actual.params):
            _match_type_vars(pp, ap, mapping, span)
        _match_type_vars(pattern.ret, actual.ret, mapping, span)
        return
    if pattern != actual:
        raise FlowError(
            "TypeError",
            "T002",
            f"Type mismatch: expected {pattern}, got {actual}",
            span,
        )


def _has_unresolved_var(ty: FlowType) -> bool:
    if isinstance(ty, TypeVar):
        return True
    if isinstance(ty, ListType):
        return _has_unresolved_var(ty.elem)
    if isinstance(ty, EnumType):
        return any(_has_unresolved_var(a) for a in ty.type_args)
    if isinstance(ty, FnType):
        return any(_has_unresolved_var(p) for p in ty.params) or _has_unresolved_var(ty.ret)
    return False


class TypeChecker:
    """Static type checker for Flow programs."""

    def __init__(self) -> None:
        self.global_env = TypeEnv()
        self.fn_sigs: dict[str, FnType] = {}
        self.fn_decls: dict[str, FnDecl] = {}
        self.extern_specs: dict[str, ExternSpec] = {}
        self.extern_decls: dict[str, ExternFnDecl] = {}
        self.enabled_builtins: set[str] = set(CORE_BUILTINS)
        self.imported_std_modules: list[str] = []
        self.record_types: dict[str, RecordType] = {}
        self.record_fields: dict[str, dict[str, FlowType]] = {}
        res_enum = builtin_result_enum()
        self.enum_defs: dict[str, EnumInfo] = {"Result": res_enum}
        self.variant_infos: dict[str, VariantInfo] = dict(res_enum.variant_map)
        self.current_fn_ret: FlowType | None = None
        self.static_env: dict[str, object] = {}

    def _resolve_type(self, node: TypeNode, type_param_scope: set[str] | None = None) -> FlowType:
        return resolve_type_node(node, self.record_types, self.enum_defs, type_param_scope)

    def check(self, program: Program) -> None:
        # Pass 0: activate any imported `std/*` modules
        for item in program.items:
            if isinstance(item, ImportDecl) and item.path in STD_MODULES:
                self.imported_std_modules.append(item.path)
                self.enabled_builtins.update(STD_MODULES[item.path])

        reserved = {"Int", "Float", "String", "Bool", "Unit", "List", "Result", "Ok", "Err"}
        # Pass 1a: pre-register all record and enum type names (forward & recursive refs)
        type_decls: list[TypeDecl] = []
        enum_decls: list[EnumDecl] = []
        for item in program.items:
            if isinstance(item, TypeDecl):
                if item.name in self.record_types or item.name in self.enum_defs or item.name in reserved:
                    raise FlowError("TypeError", "T004", f"Duplicate or reserved type name {item.name!r}", item.span)
                self.record_types[item.name] = RecordType(item.name)
                type_decls.append(item)
            elif isinstance(item, EnumDecl):
                if item.name in self.record_types or item.name in self.enum_defs or item.name in reserved:
                    raise FlowError("TypeError", "T004", f"Duplicate or reserved type name {item.name!r}", item.span)
                if len(set(item.type_params)) != len(item.type_params):
                    raise FlowError("TypeError", "T004", f"Duplicate type parameter in enum {item.name!r}", item.span)
                self.enum_defs[item.name] = EnumInfo(item.name, item.type_params, (), {})
                enum_decls.append(item)

        # Pass 1b: resolve record fields
        for item in type_decls:
            seen: set[str] = set()
            fields: dict[str, FlowType] = {}
            for f in item.fields:
                if f.name in seen:
                    raise FlowError("TypeError", "T004", f"Duplicate field {f.name!r} in type {item.name!r}", f.span)
                seen.add(f.name)
                fields[f.name] = self._resolve_type(f.type_ann)
            self.record_fields[item.name] = fields

        # Pass 1c: resolve enum variants and register constructors
        for item in enum_decls:
            tp_scope = set(item.type_params)
            variants: list[VariantInfo] = []
            vmap: dict[str, VariantInfo] = {}
            for tag_idx, v in enumerate(item.variants):
                if v.name in vmap or v.name in self.variant_infos:
                    raise FlowError("TypeError", "T004", f"Duplicate variant name {v.name!r}", v.span)
                pt = self._resolve_type(v.payload_type, tp_scope) if v.payload_type else None
                vi = VariantInfo(item.name, tag_idx, v.name, pt)
                variants.append(vi)
                vmap[v.name] = vi
                self.variant_infos[v.name] = vi
            if not variants:
                raise FlowError("TypeError", "T004", f"Enum {item.name!r} must declare at least one variant", item.span)
            self.enum_defs[item.name] = EnumInfo(item.name, item.type_params, tuple(variants), vmap)

        for item in type_decls:
            self._check_direct_record_cycle(item.name, set(), item.span)

        # Pass 2: register all top-level function & extern fn signatures
        for item in program.items:
            if isinstance(item, FnDecl):
                if item.name in self.fn_sigs or item.name in self.extern_specs or item.name in self.enabled_builtins or item.name in self.variant_infos:
                    raise FlowError(
                        "TypeError",
                        "T004",
                        f"Duplicate function definition {item.name!r}",
                        item.span,
                    )
                param_types = tuple(self._resolve_type(p.type_ann) for p in item.params)
                ret_type = self._resolve_type(item.ret_type) if item.ret_type else T_UNIT
                sig = FnType(param_types, ret_type)
                self.fn_sigs[item.name] = sig
                self.fn_decls[item.name] = item
                self.global_env.define(item.name, sig)
            elif isinstance(item, ExternFnDecl):
                if item.name in self.fn_sigs or item.name in self.extern_specs or item.name in self.enabled_builtins or item.name in self.variant_infos:
                    raise FlowError(
                        "TypeError",
                        "T004",
                        f"Duplicate extern function definition {item.name!r}",
                        item.span,
                    )
                param_types = tuple(self._resolve_type(p.type_ann) for p in item.params)
                ret_type = self._resolve_type(item.ret_type)
                for pt, pnode in zip(param_types, item.params):
                    if self._contains_fn_type(pt):
                        raise FlowError(
                            "TypeError",
                            "T019",
                            f"Closures cannot cross extern fn boundary (parameter '{pnode.name}' of '{item.name}')",
                            pnode.span,
                        )
                if self._contains_fn_type(ret_type):
                    raise FlowError(
                        "TypeError",
                        "T019",
                        f"Closures cannot cross extern fn boundary (return type of '{item.name}')",
                        item.ret_type.span,
                    )
                sig = FnType(param_types, ret_type)
                self.fn_sigs[item.name] = sig
                self.extern_decls[item.name] = item
                self.extern_specs[item.name] = ExternSpec(
                    name=item.name,
                    binding=item.binding,
                    param_names=tuple(p.name for p in item.params),
                    param_types=param_types,
                    ret_type=ret_type,
                    span=item.span,
                )
                self.global_env.define(item.name, sig)

        # Pass 3: check all top-level items in order
        for item in program.items:
            if isinstance(item, (TypeDecl, EnumDecl, ImportDecl)):
                continue
            if isinstance(item, ExternFnDecl):
                self._check_extern_contracts(item)
            elif isinstance(item, FnDecl):
                self._check_fn_decl(item)
            elif isinstance(item, LetDecl):
                self._check_let_decl(item, self.global_env)
            else:
                self._check_expr(item, self.global_env)

    def _contains_fn_type(self, ty: FlowType) -> bool:
        if isinstance(ty, FnType):
            return True
        if isinstance(ty, ListType):
            return self._contains_fn_type(ty.elem)
        if isinstance(ty, EnumType):
            return any(self._contains_fn_type(a) for a in ty.type_args)
        if isinstance(ty, RecordType):
            return any(self._contains_fn_type(ft) for ft in self.record_fields.get(ty.name, {}).values())
        return False

    def _check_extern_contracts(self, ext: ExternFnDecl) -> None:
        sig = self.fn_sigs[ext.name]
        fn_env = TypeEnv(self.global_env)
        for param, pty in zip(ext.params, sig.params):
            fn_env.define(param.name, pty)
        saved_ret = self.current_fn_ret
        self.current_fn_ret = None
        try:
            for contract in ext.contracts:
                c_env = fn_env
                if contract.kind == "ensure":
                    c_env = TypeEnv(fn_env)
                    c_env.define("result", sig.ret)
                c_type = self._check_expr(contract.expr, c_env, expected=T_BOOL)
                if c_type != T_BOOL:
                    raise FlowError(
                        "TypeError",
                        "T005",
                        f"Contract '{contract.kind}' must evaluate to Bool, got {c_type}",
                        contract.expr.span,
                    )
        finally:
            self.current_fn_ret = saved_ret

    def _check_fn_decl(self, fn: FnDecl) -> None:
        sig = self.fn_sigs[fn.name]
        fn_env = TypeEnv(self.global_env)
        for param, pty in zip(fn.params, sig.params):
            fn_env.define(param.name, pty)

        saved_ret = self.current_fn_ret
        saved_static = self.static_env
        self.current_fn_ret = None  # '?' is disallowed inside pure contract assertions
        self.static_env = {}
        try:
            for contract in fn.contracts:
                c_env = fn_env
                if contract.kind == "ensure":
                    c_env = TypeEnv(fn_env)
                    c_env.define("result", sig.ret)
                c_type = self._check_expr(contract.expr, c_env, expected=T_BOOL)
                if c_type != T_BOOL:
                    raise FlowError(
                        "TypeError",
                        "T005",
                        f"Contract '{contract.kind}' must evaluate to Bool, got {c_type}",
                        contract.expr.span,
                    )

            self.current_fn_ret = sig.ret
            body_type = self._check_block(fn.body, fn_env, expected=sig.ret)
            if body_type != sig.ret:
                hint = None
                if fn.ret_type is None:
                    hint = f"Add '-> {body_type}' to the function signature of '{fn.name}'."
                raise FlowError(
                    "TypeError",
                    "T002",
                    f"Function '{fn.name}' must return {sig.ret}, got {body_type}",
                    fn.body.span,
                    hint=hint,
                )
            verify_static_ensure_contracts(fn)
        finally:
            self.current_fn_ret = saved_ret
            self.static_env = saved_static

    def _check_let_decl(self, decl: LetDecl, env: TypeEnv) -> None:
        expected = self._resolve_type(decl.type_ann) if decl.type_ann else None
        val_type = self._check_expr(decl.value, env, expected=expected)
        if expected is not None and val_type != expected:
            raise FlowError(
                "TypeError",
                "T002",
                f"Cannot bind {val_type} to '{decl.name}: {expected}'",
                decl.value.span,
            )
        env.define(decl.name, expected or val_type)
        static_val = try_eval_static(decl.value, self.static_env)
        if static_val is not UNKNOWN:
            self.static_env[decl.name] = static_val
        elif decl.name in self.static_env:
            del self.static_env[decl.name]

    def _check_block(self, block: Block, parent_env: TypeEnv, expected: FlowType | None = None) -> FlowType:
        block_env = TypeEnv(parent_env)
        saved_static = self.static_env
        self.static_env = dict(saved_static)
        try:
            if not block.items:
                return T_UNIT
            for idx, item in enumerate(block.items):
                is_last = idx == len(block.items) - 1
                if isinstance(item, LetDecl):
                    self._check_let_decl(item, block_env)
                    if is_last:
                        return T_UNIT
                else:
                    item_ty = self._check_expr(item, block_env, expected=expected if is_last else None)
                    if is_last:
                        return item_ty
            return T_UNIT
        finally:
            self.static_env = saved_static

    def _check_expr(self, expr: Expr, env: TypeEnv, expected: FlowType | None = None) -> FlowType:
        if isinstance(expr, IntLit):
            return T_INT
        if isinstance(expr, FloatLit):
            return T_FLOAT
        if isinstance(expr, StringLit):
            return T_STRING
        if isinstance(expr, BoolLit):
            return T_BOOL
        if isinstance(expr, UnitLit):
            return T_UNIT
        if isinstance(expr, Ident):
            ty = env.lookup(expr.name)
            if ty is not None:
                return ty
            if expr.name in self.variant_infos:
                return self._check_nullary_variant(expr.name, expected, expr.span)
            if expr.name in self.enabled_builtins:
                sig = BUILTIN_SIGS[expr.name]
                if not sig.type_params:
                    return FnType(sig.params, sig.ret)
                raise FlowError(
                    "TypeError",
                    "T006",
                    f"Polymorphic builtin '{expr.name}' must be called directly",
                    expr.span,
                )
            if expr.name in BUILTIN_SIGS and expr.name not in self.enabled_builtins:
                mod = next((m for m, ns in STD_MODULES.items() if expr.name in ns), "std/...")
                raise FlowError(
                    "TypeError",
                    "T007",
                    f"Builtin '{expr.name}' requires importing {mod!r}",
                    expr.span,
                    hint=f'Add `import "{mod}"` at the top of your file.',
                )
            hint = "Use '()' for the Unit value." if expr.name == "Unit" else "Check spelling or declare it with 'let' before use."
            raise FlowError(
                "TypeError",
                "T007",
                f"Undefined identifier '{expr.name}'",
                expr.span,
                hint=hint,
            )

        if isinstance(expr, ListLit):
            if not expr.elements:
                if isinstance(expected, ListType) and not _has_unresolved_var(expected):
                    return expected
                raise FlowError(
                    "TypeError",
                    "T008",
                    "Cannot infer element type of empty list '[]'",
                    expr.span,
                    hint="Add a type annotation, e.g. 'let xs: List<Int> = []'.",
                )
            elem_expected = expected.elem if isinstance(expected, ListType) else None
            first_type = self._check_expr(expr.elements[0], env, expected=elem_expected)
            for el in expr.elements[1:]:
                el_type = self._check_expr(el, env, expected=first_type)
                if el_type != first_type:
                    raise FlowError(
                        "TypeError",
                        "T002",
                        f"List elements must share one type: expected {first_type}, got {el_type}",
                        el.span,
                    )
            return ListType(first_type)

        if isinstance(expr, UnaryOp):
            op_ty = self._check_expr(expr.operand, env)
            if expr.op == "!":
                if op_ty != T_BOOL:
                    raise FlowError("TypeError", "T002", f"Operator '!' requires Bool, got {op_ty}", expr.span)
                return T_BOOL
            if expr.op == "-":
                if op_ty not in (T_INT, T_FLOAT):
                    raise FlowError("TypeError", "T002", f"Unary '-' requires Int or Float, got {op_ty}", expr.span)
                return op_ty

        if isinstance(expr, BinaryOp):
            return self._check_binary(expr, env)

        if isinstance(expr, Block):
            return self._check_block(expr, env, expected=expected)

        if isinstance(expr, IfExpr):
            cond_ty = self._check_expr(expr.cond, env, expected=T_BOOL)
            if cond_ty != T_BOOL:
                raise FlowError("TypeError", "T002", f"'if' condition must be Bool, got {cond_ty}", expr.cond.span)
            then_ty = self._check_block(expr.then_block, env, expected=expected)
            if expr.else_branch is None:
                if then_ty != T_UNIT:
                    raise FlowError(
                        "TypeError",
                        "T009",
                        f"'if' without 'else' must have Unit body, got {then_ty}",
                        expr.then_block.span,
                        hint="Add an 'else { ... }' branch when returning a value.",
                    )
                return T_UNIT
            if isinstance(expr.else_branch, Block):
                else_ty = self._check_block(expr.else_branch, env, expected=then_ty)
            else:
                else_ty = self._check_expr(expr.else_branch, env, expected=then_ty)
            if then_ty != else_ty:
                raise FlowError(
                    "TypeError",
                    "T002",
                    f"'if' and 'else' branches must have the same type: {then_ty} vs {else_ty}",
                    expr.span,
                )
            return then_ty

        if isinstance(expr, LambdaExpr):
            return self._check_lambda(expr, env, expected)

        if isinstance(expr, IndexExpr):
            target_ty = self._check_expr(expr.target, env)
            if not isinstance(target_ty, ListType):
                raise FlowError("TypeError", "T002", f"Cannot index into non-list type {target_ty}", expr.target.span)
            idx_ty = self._check_expr(expr.index, env, expected=T_INT)
            if idx_ty != T_INT:
                raise FlowError("TypeError", "T002", f"List index must be Int, got {idx_ty}", expr.index.span)
            return target_ty.elem

        if isinstance(expr, CallExpr):
            return self._check_call(expr.callee, list(expr.args), env, expr.span, expected=expected)

        if isinstance(expr, PipeOp):
            if isinstance(expr.target, CallExpr):
                return self._check_call(expr.target.callee, [expr.left, *expr.target.args], env, expr.span, expected=expected)
            return self._check_call(expr.target, [expr.left], env, expr.span, expected=expected)

        if isinstance(expr, RecordLit):
            return self._check_record_lit(expr, env)

        if isinstance(expr, FieldAccess):
            target_ty = self._check_expr(expr.target, env)
            if not isinstance(target_ty, RecordType):
                raise FlowError("TypeError", "T002", f"Cannot access field '.{expr.field}' on non-record type {target_ty}", expr.span)
            fmap = self.record_fields[target_ty.name]
            if expr.field not in fmap:
                raise FlowError("TypeError", "T015", f"Type {target_ty.name!r} has no field {expr.field!r}", expr.span)
            return fmap[expr.field]

        if isinstance(expr, TryExpr):
            if not (isinstance(self.current_fn_ret, EnumType) and self.current_fn_ret.name == "Result"):
                raise FlowError(
                    "TypeError",
                    "T013",
                    "Operator '?' can only be used inside a function returning Result<T, E>",
                    expr.span,
                )
            inner_ty = self._check_expr(expr.expr, env)
            if not (isinstance(inner_ty, EnumType) and inner_ty.name == "Result"):
                raise FlowError(
                    "TypeError",
                    "T013",
                    f"Operator '?' requires a Result<T, E> value, got {inner_ty}",
                    expr.expr.span,
                )
            if inner_ty.type_args[1] != self.current_fn_ret.type_args[1]:
                raise FlowError(
                    "TypeError",
                    "T002",
                    f"Error type mismatch in '?': got {inner_ty.type_args[1]}, enclosing function expects {self.current_fn_ret.type_args[1]}",
                    expr.span,
                )
            return inner_ty.type_args[0]

        if isinstance(expr, MatchExpr):
            return self._check_match(expr, env, expected=expected)

        raise FlowError("TypeError", "T999", "Unhandled AST node in type checker", expr.span)

    def _check_binary(self, expr: BinaryOp, env: TypeEnv) -> FlowType:
        lt = self._check_expr(expr.left, env)
        rt = self._check_expr(expr.right, env)
        op = expr.op

        if op in ("&&", "||"):
            if lt != T_BOOL or rt != T_BOOL:
                raise FlowError("TypeError", "T002", f"Operator '{op}' requires Bool operands, got {lt} and {rt}", expr.span)
            return T_BOOL

        if op in ("==", "!="):
            if lt != rt:
                raise FlowError(
                    "TypeError",
                    "T002",
                    f"Cannot compare different types {lt} and {rt} with '{op}'",
                    expr.span,
                )
            return T_BOOL

        if op in ("<", "<=", ">", ">="):
            if lt != rt or lt not in (T_INT, T_FLOAT):
                raise FlowError(
                    "TypeError",
                    "T002",
                    f"Operator '{op}' requires matching Int or Float operands, got {lt} and {rt}",
                    expr.span,
                )
            return T_BOOL

        if op == "+":
            if lt == rt and lt in (T_INT, T_FLOAT, T_STRING):
                return lt
            hint = "Flow has no implicit conversions; convert explicitly or use matching types." if lt != rt else None
            raise FlowError(
                "TypeError",
                "T002",
                f"Operator '+' cannot be applied to {lt} and {rt}",
                expr.span,
                hint=hint,
            )

        if op in ("-", "*", "/"):
            if lt == rt and lt in (T_INT, T_FLOAT):
                return lt
            hint = "Flow has no implicit Int/Float conversion; use Float literals like '2.0'." if {lt, rt} == {T_INT, T_FLOAT} else None
            raise FlowError(
                "TypeError",
                "T002",
                f"Operator '{op}' requires matching Int or Float operands, got {lt} and {rt}",
                expr.span,
                hint=hint,
            )

        if op == "%":
            if lt == T_INT and rt == T_INT:
                return T_INT
            raise FlowError("TypeError", "T002", f"Operator '%' requires Int operands, got {lt} and {rt}", expr.span)

        raise FlowError("TypeError", "T999", f"Unknown binary operator {op!r}", expr.span)

    def _check_lambda(self, expr: LambdaExpr, env: TypeEnv, expected: FlowType | None) -> FlowType:
        exp_fn = expected if isinstance(expected, FnType) else None
        if exp_fn is not None and len(exp_fn.params) != len(expr.params):
            raise FlowError(
                "TypeError",
                "T003",
                f"Lambda expects {len(exp_fn.params)} parameter(s), got {len(expr.params)}",
                expr.span,
            )

        lam_env = TypeEnv(env)
        param_types: list[FlowType] = []
        for idx, p in enumerate(expr.params):
            if p.type_ann is not None:
                pty = self._resolve_type(p.type_ann)
                if exp_fn is not None and pty != exp_fn.params[idx]:
                    raise FlowError(
                        "TypeError",
                        "T002",
                        f"Lambda parameter '{p.name}' annotated as {pty}, expected {exp_fn.params[idx]}",
                        p.span,
                    )
            elif exp_fn is not None and not _has_unresolved_var(exp_fn.params[idx]):
                pty = exp_fn.params[idx]
            else:
                raise FlowError(
                    "TypeError",
                    "T010",
                    f"Cannot infer type of lambda parameter '{p.name}'",
                    p.span,
                    hint=f"Add a type annotation, e.g. '|{p.name}: Int| => ...'.",
                )
            lam_env.define(p.name, pty)
            param_types.append(pty)

        exp_ret = (
            self._resolve_type(expr.ret_type)
            if expr.ret_type
            else (exp_fn.ret if exp_fn and not _has_unresolved_var(exp_fn.ret) else None)
        )
        saved_fn_ret = self.current_fn_ret
        self.current_fn_ret = exp_ret
        try:
            if isinstance(expr.body, Block):
                body_ty = self._check_block(expr.body, lam_env, expected=exp_ret)
            else:
                body_ty = self._check_expr(expr.body, lam_env, expected=exp_ret)
        finally:
            self.current_fn_ret = saved_fn_ret

        if expr.ret_type is not None:
            declared_ret = self._resolve_type(expr.ret_type)
            if body_ty != declared_ret:
                raise FlowError(
                    "TypeError",
                    "T002",
                    f"Lambda body returns {body_ty}, declared {declared_ret}",
                    expr.body.span,
                )
            return FnType(tuple(param_types), declared_ret)
        return FnType(tuple(param_types), body_ty)

    def _check_nullary_variant(self, name: str, expected: FlowType | None, span: SourceSpan) -> FlowType:
        vi = self.variant_infos[name]
        edef = self.enum_defs[vi.enum_name]
        if vi.payload_type is not None:
            raise FlowError(
                "TypeError",
                "T003",
                f"Variant '{name}' requires a payload argument of type {vi.payload_type}",
                span,
            )
        if not edef.type_params:
            return EnumType(edef.name, ())
        if isinstance(expected, EnumType) and expected.name == edef.name and not _has_unresolved_var(expected):
            return expected
        raise FlowError(
            "TypeError",
            "T012",
            f"Cannot infer type arguments for variant '{name}' of enum {edef.name}",
            span,
            hint=f"Provide a type annotation or return type for {edef.name}<...>.",
        )

    def _check_variant_call(
        self,
        name: str,
        args: list[Expr],
        env: TypeEnv,
        span: SourceSpan,
        expected: FlowType | None,
    ) -> FlowType:
        vi = self.variant_infos[name]
        edef = self.enum_defs[vi.enum_name]
        if vi.payload_type is None:
            raise FlowError("TypeError", "T003", f"Nullary variant '{name}' takes no arguments", span)
        if len(args) != 1:
            raise FlowError("TypeError", "T003", f"Variant '{name}' expects 1 argument, got {len(args)}", span)
        mapping: dict[str, FlowType] = {}
        if isinstance(expected, EnumType) and expected.name == edef.name:
            for tp, ta in zip(edef.type_params, expected.type_args):
                if not _has_unresolved_var(ta):
                    mapping[tp] = ta
        payload_expected = substitute_type(vi.payload_type, mapping)
        arg_ty = self._check_expr(args[0], env, expected=payload_expected)
        _match_type_vars(vi.payload_type, arg_ty, mapping, args[0].span)
        missing_tp = [tp for tp in edef.type_params if tp not in mapping]
        if missing_tp:
            raise FlowError(
                "TypeError",
                "T012",
                f"Cannot infer full {edef.name}<{', '.join(edef.type_params)}> type for '{name}(...)'",
                span,
                hint=f"Provide a {edef.name}<...> type annotation or return type.",
            )
        return EnumType(edef.name, tuple(mapping[tp] for tp in edef.type_params))

    def _check_call(
        self,
        callee: Expr,
        args: list[Expr],
        env: TypeEnv,
        span: SourceSpan,
        expected: FlowType | None = None,
    ) -> FlowType:
        if isinstance(callee, Ident) and callee.name in self.variant_infos and env.lookup(callee.name) is None:
            return self._check_variant_call(callee.name, args, env, span, expected)

        if isinstance(callee, Ident) and callee.name in self.enabled_builtins and env.lookup(callee.name) is None:
            return self._check_builtin_call(callee.name, args, env, span)

        if isinstance(callee, Ident) and callee.name in BUILTIN_SIGS and callee.name not in self.enabled_builtins and env.lookup(callee.name) is None:
            mod = next((m for m, ns in STD_MODULES.items() if callee.name in ns), "std/...")
            raise FlowError(
                "TypeError",
                "T007",
                f"Builtin '{callee.name}' requires importing {mod!r}",
                callee.span,
                hint=f'Add `import "{mod}"` at the top of your file.',
            )

        if isinstance(callee, LambdaExpr):
            if len(callee.params) != len(args):
                raise FlowError(
                    "TypeError",
                    "T003",
                    f"Expected {len(callee.params)} argument(s), got {len(args)}",
                    span,
                )
            arg_types = tuple(self._check_expr(arg, env) for arg in args)
            expected_ret = expected if expected is not None else TypeVar("_lam_ret")
            lam_ty = self._check_lambda(callee, env, FnType(arg_types, expected_ret))
            assert isinstance(lam_ty, FnType)
            return lam_ty.ret

        callee_ty = self._check_expr(callee, env)
        if not isinstance(callee_ty, FnType):
            raise FlowError("TypeError", "T011", f"Cannot call non-function value of type {callee_ty}", callee.span)
        if len(callee_ty.params) != len(args):
            raise FlowError(
                "TypeError",
                "T003",
                f"Expected {len(callee_ty.params)} argument(s), got {len(args)}",
                span,
            )
        for arg, expected_param_ty in zip(args, callee_ty.params):
            arg_ty = self._check_expr(arg, env, expected=expected_param_ty)
            if arg_ty != expected_param_ty:
                raise FlowError(
                    "TypeError",
                    "T002",
                    f"Argument type mismatch: expected {expected_param_ty}, got {arg_ty}",
                    arg.span,
                )
        if isinstance(callee, Ident) and callee.name in self.fn_decls:
            verify_static_call_contracts(self.fn_decls[callee.name], args, self.static_env, span)
        return callee_ty.ret

    def _check_direct_record_cycle(self, name: str, visiting: set[str], span: SourceSpan) -> None:
        if name in visiting:
            raise FlowError(
                "TypeError",
                "T017",
                f"Direct recursive cycle in record type {name!r}",
                span,
                hint="Wrap recursive references in List<T> or Result<T, E>.",
            )
        visiting.add(name)
        for field_ty in self.record_fields.get(name, {}).values():
            if isinstance(field_ty, RecordType):
                self._check_direct_record_cycle(field_ty.name, visiting, span)
        visiting.remove(name)

    def _check_record_lit(self, expr: RecordLit, env: TypeEnv) -> FlowType:
        if expr.type_name not in self.record_types:
            raise FlowError("TypeError", "T001", f"Unknown record type {expr.type_name!r}", expr.span)
        rec_ty = self.record_types[expr.type_name]
        fmap = self.record_fields[expr.type_name]
        seen: set[str] = set()
        for f in expr.fields:
            if f.name in seen:
                raise FlowError("TypeError", "T004", f"Duplicate field {f.name!r} in '{expr.type_name}' literal", f.span)
            if f.name not in fmap:
                raise FlowError("TypeError", "T015", f"Type {expr.type_name!r} has no field {f.name!r}", f.span)
            seen.add(f.name)
            val_ty = self._check_expr(f.value, env, expected=fmap[f.name])
            if val_ty != fmap[f.name]:
                raise FlowError(
                    "TypeError",
                    "T002",
                    f"Field '{f.name}' expects {fmap[f.name]}, got {val_ty}",
                    f.value.span,
                )
        missing = [name for name in fmap if name not in seen]
        if missing:
            raise FlowError("TypeError", "T016", f"Missing field(s) {', '.join(missing)} in '{expr.type_name}' literal", expr.span)
        return rec_ty

    def _check_match(self, expr: MatchExpr, env: TypeEnv, expected: FlowType | None) -> FlowType:
        subj_ty = self._check_expr(expr.subject, env)
        arm_ty: FlowType | None = None if (expected is None or _has_unresolved_var(expected)) else expected
        has_catchall = False
        bool_covered: set[bool] = set()
        covered_variants: set[str] = set()
        nested_variants: dict[str, set[str]] = {}
        nested_bools: dict[str, set[bool]] = {}

        for arm in expr.arms:
            arm_env = TypeEnv(env)
            covered_v, is_catch = self._check_pattern(arm.pattern, subj_ty, arm_env)
            if is_catch:
                has_catchall = True
            elif covered_v is not None:
                covered_variants.add(covered_v)
            elif isinstance(arm.pattern, LiteralPattern) and isinstance(arm.pattern.value, bool):
                bool_covered.add(arm.pattern.value)
            elif isinstance(arm.pattern, VariantPattern) and isinstance(subj_ty, EnumType) and arm.pattern.inner is not None:
                edef = self.enum_defs[subj_ty.name]
                vi = edef.variant_map[arm.pattern.name]
                if vi.payload_type is not None:
                    inner_ty = substitute_type(vi.payload_type, dict(zip(edef.type_params, subj_ty.type_args)))
                    inner_pat = arm.pattern.inner
                    if isinstance(inner_pat, LiteralPattern) and isinstance(inner_pat.value, bool) and inner_ty == T_BOOL:
                        nested_bools.setdefault(vi.name, set()).add(inner_pat.value)
                        if nested_bools[vi.name] == {True, False}:
                            covered_variants.add(vi.name)
                    elif isinstance(inner_ty, EnumType):
                        inner_edef = self.enum_defs[inner_ty.name]
                        inner_vname: str | None = None
                        if isinstance(inner_pat, VariantPattern) and inner_pat.inner is not None:
                            ivi = inner_edef.variant_map[inner_pat.name]
                            if ivi.payload_type is not None:
                                i_sub = substitute_type(ivi.payload_type, dict(zip(inner_edef.type_params, inner_ty.type_args)))
                                if self._is_unconditional_pattern(inner_pat.inner, i_sub):
                                    inner_vname = ivi.name
                        elif isinstance(inner_pat, IdentPattern) and inner_pat.name in inner_edef.variant_map:
                            inner_vname = inner_pat.name
                        if inner_vname is not None:
                            nested_variants.setdefault(vi.name, set()).add(inner_vname)
                            if all(v.name in nested_variants[vi.name] for v in inner_edef.variants):
                                covered_variants.add(vi.name)

            if isinstance(arm.body, Block):
                body_ty = self._check_block(arm.body, arm_env, expected=arm_ty)
            else:
                body_ty = self._check_expr(arm.body, arm_env, expected=arm_ty)
            if arm_ty is None:
                arm_ty = body_ty
            elif body_ty != arm_ty:
                raise FlowError(
                    "TypeError",
                    "T002",
                    f"Match arms must return the same type: expected {arm_ty}, got {body_ty}",
                    arm.body.span,
                )

        if not has_catchall:
            if subj_ty == T_BOOL and bool_covered == {True, False}:
                pass
            elif isinstance(subj_ty, EnumType):
                edef = self.enum_defs[subj_ty.name]
                missing = [v.name for v in edef.variants if v.name not in covered_variants]
                if missing:
                    raise FlowError(
                        "TypeError",
                        "T014",
                        f"Non-exhaustive match on type {subj_ty}; missing variants: {', '.join(missing)}",
                        expr.span,
                        hint="Cover all variants or add a '_' wildcard arm.",
                    )
            else:
                raise FlowError(
                    "TypeError",
                    "T014",
                    f"Non-exhaustive match on type {subj_ty}",
                    expr.span,
                    hint="Cover all cases or add a '_' wildcard arm.",
                )
        return arm_ty or T_UNIT

    def _is_unconditional_pattern(self, pat: Pattern, subj_ty: FlowType) -> bool:
        if isinstance(pat, WildcardPattern):
            return True
        if isinstance(pat, IdentPattern):
            if isinstance(subj_ty, EnumType) and pat.name in self.enum_defs[subj_ty.name].variant_map:
                return False
            return True
        return False

    def _check_pattern(self, pat: Pattern, subj_ty: FlowType, arm_env: TypeEnv) -> tuple[str | None, bool]:
        if isinstance(pat, WildcardPattern):
            return None, True
        if isinstance(pat, IdentPattern):
            if isinstance(subj_ty, EnumType):
                edef = self.enum_defs[subj_ty.name]
                if pat.name in edef.variant_map:
                    vi = edef.variant_map[pat.name]
                    if vi.payload_type is not None:
                        raise FlowError(
                            "TypeError",
                            "T003",
                            f"Variant '{pat.name}' requires a payload pattern like '{pat.name}(x)'",
                            pat.span,
                        )
                    return vi.name, False
            arm_env.define(pat.name, subj_ty)
            return None, True
        if isinstance(pat, LiteralPattern):
            if isinstance(pat.value, bool):
                lit_ty: FlowType = T_BOOL
            elif isinstance(pat.value, int):
                lit_ty = T_INT
            elif isinstance(pat.value, float):
                lit_ty = T_FLOAT
            else:
                lit_ty = T_STRING
            if lit_ty != subj_ty:
                raise FlowError("TypeError", "T002", f"Pattern of type {lit_ty} cannot match subject of type {subj_ty}", pat.span)
            return None, False
        if isinstance(pat, VariantPattern):
            if not isinstance(subj_ty, EnumType):
                raise FlowError("TypeError", "T002", f"Variant pattern '{pat.name}(...)' requires an enum type, got {subj_ty}", pat.span)
            edef = self.enum_defs[subj_ty.name]
            if pat.name not in edef.variant_map:
                raise FlowError("TypeError", "T018", f"Enum '{subj_ty.name}' has no variant '{pat.name}'", pat.span)
            vi = edef.variant_map[pat.name]
            if vi.payload_type is None:
                raise FlowError("TypeError", "T003", f"Nullary variant '{pat.name}' cannot have a payload pattern", pat.span)
            mapping = dict(zip(edef.type_params, subj_ty.type_args))
            inner_ty = substitute_type(vi.payload_type, mapping)
            assert pat.inner is not None
            self._check_pattern(pat.inner, inner_ty, arm_env)
            covered = vi.name if self._is_unconditional_pattern(pat.inner, inner_ty) else None
            return covered, False
        return None, False

    def _check_builtin_call(self, name: str, args: list[Expr], env: TypeEnv, span: SourceSpan) -> FlowType:
        sig = BUILTIN_SIGS[name]
        if len(sig.params) != len(args):
            raise FlowError(
                "TypeError",
                "T003",
                f"Builtin '{name}' expects {len(sig.params)} argument(s), got {len(args)}",
                span,
            )
        mapping: dict[str, FlowType] = {}
        for arg, param_pat in zip(args, sig.params):
            expected_arg = substitute_type(param_pat, mapping)
            arg_ty = self._check_expr(arg, env, expected=expected_arg)
            _match_type_vars(param_pat, arg_ty, mapping, arg.span)
        return substitute_type(sig.ret, mapping)
