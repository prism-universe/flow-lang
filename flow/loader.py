"""Multi-file module loader for Flow v0.3 (`import "path.fl"`)."""

from __future__ import annotations

from pathlib import Path

from flow.ast_nodes import ImportDecl, Program, TopItem
from flow.errors import FlowError
from flow.lexer import Lexer
from flow.parser import Parser
from flow.stdlib import STD_MODULES


def load_program(source: str, filename: str = "<input>") -> Program:
    """Lex, parse, and recursively resolve all `import` declarations into one Program."""
    root_path = Path(filename).resolve() if filename != "<input>" else None
    loaded: set[Path] = set()
    visiting: set[Path] = set()
    std_loaded: set[str] = set()

    if root_path is not None:
        visiting.add(root_path)

    def _resolve_dir(current_file: str) -> Path:
        if current_file == "<input>":
            return Path.cwd()
        return Path(current_file).resolve().parent

    def _resolve_items(prog: Program, current_file: str) -> list[TopItem]:
        base_dir = _resolve_dir(current_file)
        out: list[TopItem] = []
        for item in prog.items:
            if not isinstance(item, ImportDecl):
                out.append(item)
                continue
            if item.path.startswith("std/"):
                if item.path not in STD_MODULES:
                    avail = ", ".join(sorted(STD_MODULES))
                    raise FlowError(
                        kind="ImportError",
                        code="M001",
                        message=f"Unknown standard library module: {item.path!r}",
                        span=item.span,
                        hint=f"Available std modules: {avail}.",
                    )
                if item.path not in std_loaded:
                    std_loaded.add(item.path)
                    out.append(item)
                continue
            target = (base_dir / item.path).resolve()
            if not target.is_file():
                raise FlowError(
                    kind="ImportError",
                    code="M001",
                    message=f"Module not found: {item.path!r}",
                    span=item.span,
                    hint=f"Looked at {target}.",
                )
            if target in visiting:
                raise FlowError(
                    kind="ImportError",
                    code="M002",
                    message=f"Circular import detected involving {item.path!r}",
                    span=item.span,
                    hint="Break the import cycle between these modules.",
                )
            if target in loaded:
                continue
            visiting.add(target)
            try:
                mod_src = target.read_text(encoding="utf-8")
                mod_tokens = Lexer(mod_src, str(target)).tokenize()
                mod_prog = Parser(mod_tokens).parse()
                out.extend(_resolve_items(mod_prog, str(target)))
            finally:
                visiting.remove(target)
            loaded.add(target)
        return out

    tokens = Lexer(source, filename).tokenize()
    entry_prog = Parser(tokens).parse()
    resolved = _resolve_items(entry_prog, filename)
    return Program(tuple(resolved), entry_prog.span)
