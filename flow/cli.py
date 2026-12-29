"""CLI entry point for Flow v0.5."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Callable, TextIO

from flow.ast_nodes import EnumDecl, ExternFnDecl, FnDecl, TypeDecl
from flow.bytecode import disassemble
from flow.capabilities import CapabilityPolicy, collect_capability_details
from flow.checker import TypeChecker
from flow.compiler import BytecodeCompiler
from flow.errors import FlowError
from flow.eval import Evaluator
from flow.loader import load_program
from flow.vm import FlowVM


def run_source(
    source: str,
    filename: str = "<input>",
    check_only: bool = False,
    stdout: TextIO | None = None,
    engine: str = "vm",
    policy: CapabilityPolicy | None = None,
    host_fns: dict[str, Callable[..., Any]] | None = None,
) -> Any:
    """Lex, parse, resolve imports, type-check, and optionally execute Flow source code."""
    program = load_program(source, filename)
    checker = TypeChecker()
    checker.check(program)
    if check_only:
        return None
    if engine == "eval":
        return Evaluator(
            stdout=stdout,
            variant_infos=checker.variant_infos,
            policy=policy,
            extern_specs=checker.extern_specs,
            record_fields=checker.record_fields,
            host_fns=host_fns,
        ).run(program)
    if engine == "vm":
        module = BytecodeCompiler(variant_infos=checker.variant_infos).compile(program)
        return FlowVM(
            stdout=stdout,
            policy=policy,
            extern_specs=checker.extern_specs,
            record_fields=checker.record_fields,
            host_fns=host_fns,
        ).run(module)
    raise ValueError(f"Unknown engine: {engine!r}")


def check_source_manifest(source: str, filename: str = "<input>") -> dict[str, Any]:
    """Type-check source and return a structured manifest including required capabilities & FFI."""
    program = load_program(source, filename)
    TypeChecker().check(program)
    caps, ffi_targets = collect_capability_details(program)
    result: dict[str, Any] = {
        "ok": True,
        "required_capabilities": caps,
    }
    if ffi_targets:
        result["required_ffi"] = ffi_targets
    return result


def inspect_source(source: str, filename: str = "<input>") -> dict[str, Any]:
    """Return full machine-readable schema, contracts, std modules, and capabilities."""
    program = load_program(source, filename)
    checker = TypeChecker()
    checker.check(program)
    caps, ffi_targets = collect_capability_details(program)

    types_out = [
        {
            "name": item.name,
            "fields": {f.name: str(checker.record_fields[item.name][f.name]) for f in item.fields},
        }
        for item in program.items
        if isinstance(item, TypeDecl)
    ]
    enums_out = [
        {
            "name": item.name,
            "type_params": list(item.type_params),
            "variants": [
                {"name": v.name, "payload": str(checker.enum_defs[item.name].variant_map[v.name].payload_type) if v.payload_type else None}
                for v in item.variants
            ],
        }
        for item in program.items
        if isinstance(item, EnumDecl)
    ]
    funcs_out = [
        {
            "name": item.name,
            "params": [{"name": p.name, "type": str(checker.fn_sigs[item.name].params[i])} for i, p in enumerate(item.params)],
            "return_type": str(checker.fn_sigs[item.name].ret),
            "contracts": [c.kind for c in item.contracts],
        }
        for item in program.items
        if isinstance(item, FnDecl)
    ]
    externs_out = [
        {
            "name": item.name,
            "binding": item.binding,
            "params": [{"name": p.name, "type": str(checker.fn_sigs[item.name].params[i])} for i, p in enumerate(item.params)],
            "return_type": str(checker.fn_sigs[item.name].ret),
            "contracts": [c.kind for c in item.contracts],
        }
        for item in program.items
        if isinstance(item, ExternFnDecl)
    ]

    return {
        "ok": True,
        "types": types_out,
        "enums": enums_out,
        "functions": funcs_out,
        "externs": externs_out,
        "std_modules": sorted(set(checker.imported_std_modules)),
        "required_capabilities": caps,
        "required_ffi": ffi_targets,
    }


def disassemble_source(source: str, filename: str = "<input>") -> str:
    """Lex, parse, resolve imports, type-check, compile, and disassemble Flow source code."""
    program = load_program(source, filename)
    checker = TypeChecker()
    checker.check(program)
    module = BytecodeCompiler(variant_infos=checker.variant_infos).compile(program)
    return disassemble(module.main_code)


def _build_policy_from_args(args: argparse.Namespace) -> CapabilityPolicy:
    """Build deny-by-default CLI sandbox policy from flags."""
    if args.allow_all:
        return CapabilityPolicy.allow_all()
    read_allowed = bool(args.allow_read) and not args.no_fs
    write_allowed = bool(args.allow_write) and not args.no_fs
    net_allowed = bool(args.allow_net)
    env_allowed = bool(args.allow_env)
    ffi_allowed = bool(args.allow_ffi)
    return CapabilityPolicy(
        read_allowed=read_allowed,
        write_allowed=write_allowed,
        net_allowed=net_allowed,
        env_allowed=env_allowed,
        ffi_allowed=ffi_allowed,
        read_dirs=tuple(args.allow_read),
        write_dirs=tuple(args.allow_write),
        net_hosts=tuple(args.allow_net),
        env_keys=tuple(args.allow_env),
        ffi_targets=tuple(args.allow_ffi),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="flow", description="Flow v0.5 language runner")
    sub = parser.add_subparsers(dest="command", required=True)

    sp_run = sub.add_parser("run", help="Execute a .fl file (deny-by-default sandbox)")
    sp_run.add_argument("file", help="Path to Flow source file")
    sp_run.add_argument("--engine", choices=("vm", "eval"), default="vm", help="Execution engine (default: vm)")
    sp_run.add_argument("--allow-all", action="store_true", help="Grant all capabilities (trusted local scripts)")
    sp_run.add_argument("--allow-read", action="append", default=[], help="Allow reading inside directory")
    sp_run.add_argument("--allow-write", action="append", default=[], help="Allow writing inside directory")
    sp_run.add_argument("--allow-net", action="append", default=[], help="Allow HTTP to host pattern (e.g. api.example.com or *)")
    sp_run.add_argument("--allow-env", action="append", default=[], help="Allow reading env var pattern (e.g. API_KEY or *)")
    sp_run.add_argument("--allow-ffi", action="append", default=[], help="Allow extern fn target pattern (e.g. py:math.* or *)")
    sp_run.add_argument("--no-fs", action="store_true", help="Explicitly disable filesystem access")
    sp_run.add_argument("--json", action="store_true", help="Emit diagnostics as JSON")

    sp_check = sub.add_parser("check", help="Type-check a .fl file and emit capability manifest")
    sp_check.add_argument("file", help="Path to Flow source file")
    sp_check.add_argument("--json", action="store_true", help="Emit diagnostics & manifest as JSON")

    sp_inspect = sub.add_parser("inspect", help="Emit machine-readable schema, contracts & capabilities")
    sp_inspect.add_argument("file", help="Path to Flow source file")
    sp_inspect.add_argument("--json", action="store_true", help="Emit schema as JSON")

    sp_dis = sub.add_parser("dis", help="Disassemble bytecode for a .fl file")
    sp_dis.add_argument("file", help="Path to Flow source file")
    sp_dis.add_argument("--json", action="store_true", help="Emit diagnostics as JSON")

    args = parser.parse_args(argv)
    path = Path(args.file)
    if not path.is_file():
        err = FlowError("IOError", "I001", f"File not found: {args.file}")
        if args.json:
            print(json.dumps({"ok": False, "error": err.to_dict()}, indent=2), file=sys.stderr)
        else:
            print(err.format_human(), file=sys.stderr)
        return 1

    source = path.read_text(encoding="utf-8")
    try:
        if args.command == "dis":
            print(disassemble_source(source, filename=str(path)))
        elif args.command == "check":
            manifest = check_source_manifest(source, filename=str(path))
            if args.json:
                print(json.dumps(manifest))
        elif args.command == "inspect":
            info = inspect_source(source, filename=str(path))
            print(json.dumps(info, indent=2))
        else:
            policy = _build_policy_from_args(args)
            run_source(source, filename=str(path), engine=args.engine, policy=policy)
    except FlowError as err:
        if args.json:
            print(json.dumps({"ok": False, "error": err.to_dict()}, indent=2), file=sys.stderr)
        else:
            print(err.format_human(source), file=sys.stderr)
        return 1
    return 0
