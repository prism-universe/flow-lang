"""Bytecode instruction set, CodeObject format, and disassembler for Flow v0.2."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum, auto
from typing import Any

from flow.errors import SourceSpan


class OpCode(IntEnum):
    # Stack & constants
    LOAD_CONST = auto()
    LOAD_UNIT = auto()
    POP = auto()
    DUP = auto()

    # Variables & closures
    LOAD_LOCAL = auto()
    STORE_LOCAL = auto()
    LOAD_UPVALUE = auto()
    LOAD_GLOBAL = auto()
    STORE_GLOBAL = auto()
    MAKE_CLOSURE = auto()

    # Unary & binary operations
    NEG = auto()
    NOT = auto()
    ADD = auto()
    SUB = auto()
    MUL = auto()
    DIV = auto()
    MOD = auto()
    EQ = auto()
    NEQ = auto()
    LT = auto()
    LTE = auto()
    GT = auto()
    GTE = auto()

    # Control flow
    JUMP = auto()
    JUMP_IF_FALSE = auto()
    JUMP_IF_TRUE = auto()

    # Collections & records
    BUILD_LIST = auto()
    INDEX_LIST = auto()
    BUILD_RECORD = auto()
    GET_FIELD = auto()

    # Algebraic data types (uniform for enums & Result) & pattern matching
    MAKE_VARIANT = auto()
    CHECK_TAG = auto()
    UNWRAP_PAYLOAD = auto()
    TRY_UNWRAP = auto()

    # Calls, returns & contracts
    CALL = auto()
    RETURN = auto()
    CHECK_REQUIRE = auto()
    CHECK_ENSURE = auto()


@dataclass(frozen=True)
class UpvalueSpec:
    """Describes how a closure captures an immutable binding from its enclosing function."""

    is_local: bool
    index: int
    name: str


@dataclass(frozen=True)
class Instruction:
    """Single bytecode instruction with exact source span for diagnostics."""

    op: OpCode
    operand: Any = None
    span: SourceSpan | None = None


@dataclass
class CodeObject:
    """Compiled bytecode unit for a module, function, or lambda."""

    name: str
    arity: int
    local_count: int
    instructions: list[Instruction] = field(default_factory=list)
    raw_ops: list[int] = field(default_factory=list)
    raw_args: list[Any] = field(default_factory=list)
    constants: list[Any] = field(default_factory=list)
    upvalues: list[UpvalueSpec] = field(default_factory=list)
    ensure_ip: int | None = None
    result_slot: int | None = None
    is_function: bool = False

    def add_const(self, value: Any) -> int:
        # Avoid deduplicating bool with int (True == 1, False == 0 in Python)
        for idx, existing in enumerate(self.constants):
            if type(existing) is type(value) and existing == value:
                return idx
        self.constants.append(value)
        return len(self.constants) - 1

    def emit(self, op: OpCode, operand: Any = None, span: SourceSpan | None = None) -> int:
        idx = len(self.instructions)
        self.instructions.append(Instruction(op, operand, span))
        self.raw_ops.append(int(op))
        self.raw_args.append(operand)
        return idx

    def patch_jump(self, instr_idx: int, target_ip: int) -> None:
        old = self.instructions[instr_idx]
        self.instructions[instr_idx] = Instruction(old.op, target_ip, old.span)
        self.raw_args[instr_idx] = target_ip

    def replace_instr(self, instr_idx: int, op: OpCode, operand: Any = None, span: SourceSpan | None = None) -> None:
        self.instructions[instr_idx] = Instruction(op, operand, span)
        self.raw_ops[instr_idx] = int(op)
        self.raw_args[instr_idx] = operand


def disassemble(code: CodeObject, indent: int = 0) -> str:
    """Render a human-readable disassembly of a CodeObject and nested closures."""
    pad = "  " * indent
    lines = [
        f"{pad}== {code.name} (arity={code.arity}, locals={code.local_count}, upvalues={len(code.upvalues)}) =="
    ]
    if code.upvalues:
        uvs = ", ".join(
            f"{'local' if u.is_local else 'upval'}[{u.index}]({u.name})" for u in code.upvalues
        )
        lines.append(f"{pad}  upvalues: {uvs}")
    if code.ensure_ip is not None:
        lines.append(f"{pad}  ensure_ip: {code.ensure_ip:04d}, result_slot: {code.result_slot}")

    nested: list[CodeObject] = []
    for ip, ins in enumerate(code.instructions):
        line_no = f"{ins.span.line:4d}" if ins.span else "   -"
        op_str = f"{ins.op.name:<15}"
        operand_str = ""
        if ins.op in (OpCode.LOAD_CONST, OpCode.MAKE_CLOSURE):
            val = code.constants[ins.operand]
            if isinstance(val, CodeObject):
                nested.append(val)
                operand_str = f"{ins.operand} (<fn {val.name}>)"
            else:
                operand_str = f"{ins.operand} ({val!r})"
        elif ins.operand is not None:
            operand_str = repr(ins.operand)
        lines.append(f"{pad}  {ip:04d}  L{line_no}  {op_str} {operand_str}".rstrip())

    for sub in nested:
        lines.append("")
        lines.append(disassemble(sub, indent + 1))
    return "\n".join(lines)
