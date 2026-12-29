"""Structured diagnostics for Flow compile-time and runtime errors."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SourceSpan:
    """1-based source location span for an AST node or token."""

    file: str
    line: int
    col: int
    end_line: int
    end_col: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "col": self.col,
            "end_line": self.end_line,
            "end_col": self.end_col,
        }


class FlowError(Exception):
    """Structured error carrying human-readable and machine-readable details."""

    def __init__(
        self,
        kind: str,
        code: str,
        message: str,
        span: SourceSpan | None = None,
        hint: str | None = None,
    ) -> None:
        super().__init__(message)
        self.kind = kind
        self.code = code
        self.message = message
        self.span = span
        self.hint = hint

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "code": self.code,
            "message": self.message,
            "span": self.span.to_dict() if self.span else None,
            "hint": self.hint,
        }

    def format_human(self, source: str | None = None) -> str:
        loc = ""
        if self.span:
            loc = f"{self.span.file}:{self.span.line}:{self.span.col}: "
        lines = [f"{loc}[{self.code}] {self.kind}: {self.message}"]
        if source and self.span and self.span.line >= 1:
            src_lines = source.splitlines()
            if self.span.line <= len(src_lines):
                line_text = src_lines[self.span.line - 1]
                gutter = f"{self.span.line} | "
                lines.append(f"  {gutter}{line_text}")
                caret_pad = " " * (len(gutter) + max(0, self.span.col - 1))
                width = 1
                if self.span.end_line == self.span.line:
                    width = max(1, self.span.end_col - self.span.col)
                lines.append(f"  {caret_pad}{'^' * width}")
        if self.hint:
            lines.append(f"  hint: {self.hint}")
        return "\n".join(lines)
