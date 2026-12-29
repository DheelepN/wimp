# SPDX-License-Identifier: MIT OR Apache-2.0
"""Structured compiler diagnostics with teaching fix-it hints."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Span:
    file: str
    line: int
    col: int
    end_col: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "col": self.col,
            "end_col": self.end_col or (self.col + 1),
        }


@dataclass(frozen=True)
class Diagnostic:
    code: str
    severity: str  # "error" | "warning" | "note"
    message: str
    span: Span
    hint: str | None = None

    def format(self) -> str:
        loc = f"{self.span.file}:{self.span.line}:{self.span.col}"
        out = f"{self.severity}[{self.code}]: {self.message}\n  --> {loc}"
        if self.hint:
            out += f"\n   = help: {self.hint}"
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "span": self.span.to_dict(),
            "hint": self.hint,
        }


class CompileError(Exception):
    """Raised when lexing, parsing, or static checking fails."""

    def __init__(self, diagnostics: list[Diagnostic]):
        self.diagnostics = diagnostics
        super().__init__("\n".join(d.format() for d in diagnostics))
