"""Stack-based bytecode virtual machine for Flow v0.2."""

from __future__ import annotations

from dataclasses import dataclass
import sys
from typing import Any, Callable, TextIO

from flow.bytecode import CodeObject, OpCode
from flow.capabilities import CapabilityPolicy
from flow.compiler import CompiledModule
from flow.errors import FlowError, SourceSpan
from flow.eval import UNIT, RecordValue, VariantValue, format_value, make_result_value
from flow.interop import ExternSpec, make_extern_callable
from flow.stdlib import make_stdlib_builtins

# Pre-bound integer opcode constants for fast dispatch
_OP_LOAD_CONST = int(OpCode.LOAD_CONST)
_OP_LOAD_UNIT = int(OpCode.LOAD_UNIT)
_OP_POP = int(OpCode.POP)
_OP_DUP = int(OpCode.DUP)
_OP_LOAD_LOCAL = int(OpCode.LOAD_LOCAL)
_OP_STORE_LOCAL = int(OpCode.STORE_LOCAL)
_OP_LOAD_UPVALUE = int(OpCode.LOAD_UPVALUE)
_OP_LOAD_GLOBAL = int(OpCode.LOAD_GLOBAL)
_OP_STORE_GLOBAL = int(OpCode.STORE_GLOBAL)
_OP_MAKE_CLOSURE = int(OpCode.MAKE_CLOSURE)
_OP_NEG = int(OpCode.NEG)
_OP_NOT = int(OpCode.NOT)
_OP_ADD = int(OpCode.ADD)
_OP_SUB = int(OpCode.SUB)
_OP_MUL = int(OpCode.MUL)
_OP_DIV = int(OpCode.DIV)
_OP_MOD = int(OpCode.MOD)
_OP_EQ = int(OpCode.EQ)
_OP_NEQ = int(OpCode.NEQ)
_OP_LT = int(OpCode.LT)
_OP_LTE = int(OpCode.LTE)
_OP_GT = int(OpCode.GT)
_OP_GTE = int(OpCode.GTE)
_OP_JUMP = int(OpCode.JUMP)
_OP_JUMP_IF_FALSE = int(OpCode.JUMP_IF_FALSE)
_OP_JUMP_IF_TRUE = int(OpCode.JUMP_IF_TRUE)
_OP_BUILD_LIST = int(OpCode.BUILD_LIST)
_OP_INDEX_LIST = int(OpCode.INDEX_LIST)
_OP_BUILD_RECORD = int(OpCode.BUILD_RECORD)
_OP_GET_FIELD = int(OpCode.GET_FIELD)
_OP_MAKE_VARIANT = int(OpCode.MAKE_VARIANT)
_OP_CHECK_TAG = int(OpCode.CHECK_TAG)
_OP_UNWRAP_PAYLOAD = int(OpCode.UNWRAP_PAYLOAD)
_OP_TRY_UNWRAP = int(OpCode.TRY_UNWRAP)
_OP_CALL = int(OpCode.CALL)
_OP_RETURN = int(OpCode.RETURN)
_OP_CHECK_REQUIRE = int(OpCode.CHECK_REQUIRE)
_OP_CHECK_ENSURE = int(OpCode.CHECK_ENSURE)


@dataclass(frozen=True)
class ClosureValue:
    """Runtime representation of a compiled Flow function or lambda with captured immutable values."""

    code: CodeObject
    upvalues: tuple[Any, ...]


class CallFrame:
    """Single activation record on the VM call stack."""

    __slots__ = ("closure", "code", "locals", "ip", "call_span", "stack_base")

    def __init__(
        self,
        closure: ClosureValue,
        local_slots: list[Any],
        ip: int = 0,
        call_span: SourceSpan | None = None,
        stack_base: int = 0,
    ) -> None:
        self.closure = closure
        self.code = closure.code
        self.locals = local_slots
        self.ip = ip
        self.call_span = call_span
        self.stack_base = stack_base


class FlowVM:
    """Executes a CompiledModule using O(1) local/global slots and explicit call frames."""

    def __init__(
        self,
        stdout: TextIO | None = None,
        max_call_depth: int = 1000,
        max_reentry_depth: int = 120,
        policy: CapabilityPolicy | None = None,
        extern_specs: dict[str, ExternSpec] | None = None,
        record_fields: dict[str, dict[str, Any]] | None = None,
        host_fns: dict[str, Callable[..., Any]] | None = None,
    ) -> None:
        self.stdout = stdout or sys.stdout
        self.max_call_depth = max_call_depth
        self.max_reentry_depth = max_reentry_depth
        self.policy = policy or CapabilityPolicy.allow_all()
        self.extern_specs = extern_specs or {}
        self.record_fields = record_fields or {}
        self.host_fns = host_fns or {}
        self.reentry_depth = 0
        self.stack: list[Any] = []
        self.frames: list[CallFrame] = []
        self.globals: list[Any] = []

    def _make_builtins(self) -> dict[str, Callable[[list[Any], SourceSpan], Any]]:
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
            return [self.call_value(fn, [item], span) for item in xs]

        def b_filter(args: list[Any], span: SourceSpan) -> list[Any]:
            xs, pred = args
            return [item for item in xs if self.call_value(pred, [item], span)]

        def b_reduce(args: list[Any], span: SourceSpan) -> Any:
            xs, acc, fn = args
            for item in xs:
                acc = self.call_value(fn, [acc, item], span)
            return acc

        def b_assert(args: list[Any], span: SourceSpan) -> Any:
            cond, msg = args
            if not cond:
                raise FlowError("AssertionError", "R003", f"Assertion failed: {msg}", span)
            return UNIT

        return {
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
            **make_stdlib_builtins(UNIT, make_result_value, self.policy, self.call_value),
        }

    def run(self, module: CompiledModule) -> Any:
        self.stack.clear()
        self.frames.clear()
        self.reentry_depth = 0
        self.globals = [UNIT] * len(module.global_names)
        builtins = self._make_builtins()
        for name, slot in module.builtin_slots.items():
            self.globals[slot] = builtins[name]
        for name, slot in module.extern_slots.items():
            spec = self.extern_specs[name]
            self.globals[slot] = make_extern_callable(
                spec,
                self.record_fields,
                UNIT,
                RecordValue,
                VariantValue,
                make_result_value,
                self.policy,
                self.host_fns,
            )

        main_closure = ClosureValue(module.main_code, ())
        self._push_frame(main_closure, [], None)
        return self._dispatch(target_depth=0)

    def call_value(self, fn_val: Any, args: list[Any], call_span: SourceSpan) -> Any:
        """Invoke a Flow ClosureValue or builtin callable from host code (e.g. map/filter/reduce)."""
        if callable(fn_val):
            return fn_val(args, call_span)
        if isinstance(fn_val, ClosureValue):
            if self.reentry_depth >= self.max_reentry_depth:
                raise FlowError(
                    "RuntimeError",
                    "R005",
                    f"Maximum callback re-entry depth ({self.max_reentry_depth}) exceeded",
                    call_span,
                    hint="Avoid deeply recursive calls nested inside map/filter/reduce.",
                )
            self.reentry_depth += 1
            try:
                base_depth = len(self.frames)
                self._push_frame(fn_val, args, call_span)
                return self._dispatch(target_depth=base_depth)
            finally:
                self.reentry_depth -= 1
        raise FlowError("RuntimeError", "R999", "Attempted to call non-function value", call_span)

    def _push_frame(self, closure: ClosureValue, args: list[Any], call_span: SourceSpan | None) -> None:
        if len(self.frames) >= self.max_call_depth:
            raise FlowError(
                "RuntimeError",
                "R005",
                f"Maximum call stack depth ({self.max_call_depth}) exceeded",
                call_span,
                hint="Check for infinite recursion.",
            )
        local_slots = [UNIT] * closure.code.local_count
        if args:
            local_slots[: len(args)] = args
        self.frames.append(CallFrame(closure, local_slots, 0, call_span, len(self.stack)))

    def _dispatch(self, target_depth: int) -> Any:
        stack = self.stack
        append = stack.append
        pop = stack.pop
        frames = self.frames
        globals_ = self.globals
        max_depth = self.max_call_depth

        frame = frames[-1]
        code = frame.code
        raw_ops = code.raw_ops
        raw_args = code.raw_args
        consts = code.constants
        locals_ = frame.locals
        upvalues = frame.closure.upvalues
        ip = frame.ip

        while True:
            op = raw_ops[ip]
            arg = raw_args[ip]
            ip += 1

            # Most frequent opcodes first
            if op == _OP_LOAD_LOCAL:
                append(locals_[arg])
            elif op == _OP_LOAD_CONST:
                append(consts[arg])
            elif op == _OP_LOAD_GLOBAL:
                append(globals_[arg])
            elif op == _OP_ADD:
                b = pop()
                a = pop()
                append(a + b)
            elif op == _OP_SUB:
                b = pop()
                a = pop()
                append(a - b)
            elif op == _OP_CALL:
                if arg == 0:
                    args: list[Any] = []
                else:
                    args = stack[-arg:]
                    del stack[-arg:]
                callee = pop()
                if type(callee) is ClosureValue:
                    if len(frames) >= max_depth:
                        span = code.instructions[ip - 1].span
                        raise FlowError(
                            "RuntimeError",
                            "R005",
                            f"Maximum call stack depth ({max_depth}) exceeded",
                            span,
                            hint="Check for infinite recursion.",
                        )
                    frame.ip = ip
                    call_span = code.instructions[ip - 1].span
                    sub_code = callee.code
                    new_locals = [UNIT] * sub_code.local_count
                    if arg:
                        new_locals[:arg] = args
                    frame = CallFrame(callee, new_locals, 0, call_span, len(stack))
                    frames.append(frame)
                    code = sub_code
                    raw_ops = sub_code.raw_ops
                    raw_args = sub_code.raw_args
                    consts = sub_code.constants
                    locals_ = new_locals
                    upvalues = callee.upvalues
                    ip = 0
                elif callable(callee):
                    span = code.instructions[ip - 1].span
                    frame.ip = ip
                    append(callee(args, span))
                else:
                    span = code.instructions[ip - 1].span
                    raise FlowError("RuntimeError", "R999", "Attempted to call non-function value", span)
            elif op == _OP_RETURN:
                result = pop()
                frames.pop()
                if len(frames) == target_depth:
                    return result
                append(result)
                frame = frames[-1]
                code = frame.code
                raw_ops = code.raw_ops
                raw_args = code.raw_args
                consts = code.constants
                locals_ = frame.locals
                upvalues = frame.closure.upvalues
                ip = frame.ip
            elif op == _OP_JUMP_IF_FALSE:
                if not pop():
                    ip = arg
            elif op == _OP_JUMP:
                ip = arg
            elif op == _OP_LTE:
                b = pop()
                a = pop()
                append(a <= b)
            elif op == _OP_LT:
                b = pop()
                a = pop()
                append(a < b)
            elif op == _OP_GTE:
                b = pop()
                a = pop()
                append(a >= b)
            elif op == _OP_GT:
                b = pop()
                a = pop()
                append(a > b)
            elif op == _OP_EQ:
                b = pop()
                a = pop()
                append(a == b)
            elif op == _OP_NEQ:
                b = pop()
                a = pop()
                append(a != b)
            elif op == _OP_MUL:
                b = pop()
                a = pop()
                append(a * b)
            elif op == _OP_DIV:
                b = pop()
                a = pop()
                if b == 0:
                    raise FlowError("RuntimeError", "R001", "Division by zero", code.instructions[ip - 1].span)
                append(a // b if isinstance(a, int) else a / b)
            elif op == _OP_MOD:
                b = pop()
                a = pop()
                if b == 0:
                    raise FlowError("RuntimeError", "R001", "Modulo by zero", code.instructions[ip - 1].span)
                append(a % b)
            elif op == _OP_STORE_LOCAL:
                locals_[arg] = pop()
            elif op == _OP_LOAD_UPVALUE:
                append(upvalues[arg])
            elif op == _OP_STORE_GLOBAL:
                globals_[arg] = pop()
            elif op == _OP_POP:
                pop()
            elif op == _OP_LOAD_UNIT:
                append(UNIT)
            elif op == _OP_JUMP_IF_TRUE:
                if pop():
                    ip = arg
            elif op == _OP_NEG:
                append(-pop())
            elif op == _OP_NOT:
                append(not pop())
            elif op == _OP_DUP:
                append(stack[-1])
            elif op == _OP_MAKE_CLOSURE:
                sub_code = consts[arg]
                uvs = tuple(
                    locals_[u.index] if u.is_local else upvalues[u.index]
                    for u in sub_code.upvalues
                )
                append(ClosureValue(sub_code, uvs))
            elif op == _OP_BUILD_LIST:
                if arg == 0:
                    append([])
                else:
                    elems = stack[-arg:]
                    del stack[-arg:]
                    append(elems)
            elif op == _OP_INDEX_LIST:
                idx = pop()
                lst = pop()
                if idx < 0 or idx >= len(lst):
                    raise FlowError(
                        "RuntimeError",
                        "R002",
                        f"List index {idx} out of bounds for length {len(lst)}",
                        code.instructions[ip - 1].span,
                    )
                append(lst[idx])
            elif op == _OP_BUILD_RECORD:
                type_name, field_names = arg
                count = len(field_names)
                if count == 0:
                    fields: dict[str, Any] = {}
                else:
                    vals = stack[-count:]
                    del stack[-count:]
                    fields = dict(zip(field_names, vals))
                append(RecordValue(type_name, fields))
            elif op == _OP_GET_FIELD:
                append(pop().fields[arg])
            elif op == _OP_MAKE_VARIANT:
                type_name, tag_index, tag_name, has_payload = arg
                payload = pop() if has_payload else UNIT
                append(VariantValue(type_name, tag_index, tag_name, payload))
            elif op == _OP_CHECK_TAG:
                type_name, tag_index = arg
                val = pop()
                append(type(val) is VariantValue and val.type_name == type_name and val.tag == tag_index)
            elif op == _OP_UNWRAP_PAYLOAD:
                append(pop().payload)
            elif op == _OP_TRY_UNWRAP:
                res = pop()
                if res.tag == 0:
                    append(res.payload)
                else:
                    # Drop any partially evaluated operands belonging to this frame
                    if len(stack) > frame.stack_base:
                        del stack[frame.stack_base:]
                    if code.ensure_ip is not None and code.result_slot is not None:
                        locals_[code.result_slot] = res
                        ip = code.ensure_ip
                    else:
                        frames.pop()
                        if len(frames) == target_depth:
                            return res
                        append(res)
                        frame = frames[-1]
                        code = frame.code
                        raw_ops = code.raw_ops
                        raw_args = code.raw_args
                        consts = code.constants
                        locals_ = frame.locals
                        upvalues = frame.closure.upvalues
                        ip = frame.ip
            elif op == _OP_CHECK_REQUIRE:
                if not pop():
                    fn_name, c_span = arg
                    cs = frame.call_span
                    loc = f"{cs.file}:{cs.line}:{cs.col}" if cs else "unknown"
                    raise FlowError(
                        "ContractViolation",
                        "C001",
                        f"Precondition failed in '{fn_name}' (called at {loc})",
                        c_span,
                        hint="Caller violated a 'require' contract.",
                    )
            elif op == _OP_CHECK_ENSURE:
                if not pop():
                    fn_name, c_span = arg
                    res_val = locals_[code.result_slot] if code.result_slot is not None else UNIT
                    raise FlowError(
                        "ContractViolation",
                        "C002",
                        f"Postcondition failed in '{fn_name}' (result = {format_value(res_val)})",
                        c_span,
                        hint="Function return value violated an 'ensure' contract.",
                    )
            else:
                raise RuntimeError(f"Unknown opcode: {op}")
