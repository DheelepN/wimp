# SPDX-License-Identifier: MIT OR Apache-2.0
"""Lexer for wimp v0.1 with strict size limits (compiler-as-attack-surface protection)."""

from __future__ import annotations

from dataclasses import dataclass

from .diagnostics import CompileError, Diagnostic, Span

MAX_SOURCE_BYTES = 1_048_576  # 1 MiB cap per source file
MAX_TOKENS = 100_000

KEYWORDS = frozenset({
    "packet",
    "struct",
    "fn",
    "let",
    "var",
    "secret",
    "untrusted",
    "reveal",
    "unsafe",
    "match",
    "if",
    "else",
    "return",
    "repeat",
    "end",
    "reject",
    "require",
    "charge",
    "record_label_start",
    "jump",
    "seek",
    "in",
    "true",
    "false",
    "none",
    "big_endian",
    "little_endian",
    "strict",
    "canonical_build",
    "raw_preserving",
    "derive",
    "redact",
    "try",
})

MULTI_OPS = ("|>", "=>", "->", "==", "!=", "<=", ">=", "&&", "||", "<<", ">>", ":=", "+=", "-=", "::")
SINGLE_OPS = set("(){}[],:;=.+-*/%<>!&|?@")


@dataclass(frozen=True)
class Token:
    kind: str  # "KW" | "IDENT" | "INT" | "STR" | "OP" | "EOF"
    value: str
    span: Span


def _decode_escape(ch: str, span: Span) -> str:
    table = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "0": "\0"}
    if ch not in table:
        raise CompileError([Diagnostic(
            "SEC901", "error", f"invalid string escape '\\{ch}'", span,
            "use one of \\n, \\r, \\t, \\\\, \\\", \\0",
        )])
    return table[ch]


def tokenize(source: str, filename: str = "<input>") -> list[Token]:
    if len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise CompileError([Diagnostic(
            "SEC900", "error",
            f"source exceeds compiler size limit ({MAX_SOURCE_BYTES} bytes)",
            Span(filename, 1, 1),
            "split large specs into smaller modules",
        )])

    tokens: list[Token] = []
    n = len(source)
    i = 0
    line = 1
    col = 1

    def push(kind: str, value: str, sline: int, scol: int, ecol: int) -> None:
        if len(tokens) >= MAX_TOKENS:
            raise CompileError([Diagnostic(
                "SEC900", "error", f"token count exceeds compiler limit ({MAX_TOKENS})",
                Span(filename, sline, scol), "simplify the spec or split modules",
            )])
        tokens.append(Token(kind, value, Span(filename, sline, scol, ecol)))

    while i < n:
        ch = source[i]
        # Whitespace
        if ch in " \t\r":
            i += 1
            col += 1
            continue
        if ch == "\n":
            i += 1
            line += 1
            col = 1
            continue
        # Line comment //
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            col += 2
            while i < n and source[i] != "\n":
                i += 1
                col += 1
            continue
        # Block comment /* ... */ (non-nesting, capped by source size)
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            sline, scol = line, col
            i += 2
            col += 2
            closed = False
            while i + 1 < n:
                if source[i] == "*" and source[i + 1] == "/":
                    i += 2
                    col += 2
                    closed = True
                    break
                if source[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                i += 1
            if not closed:
                raise CompileError([Diagnostic(
                    "SEC902", "error", "unterminated block comment",
                    Span(filename, sline, scol),
                )])
            continue

        # String literal
        if ch == '"':
            sline, scol = line, col
            i += 1
            col += 1
            buf: list[str] = []
            closed = False
            while i < n:
                c = source[i]
                if c == '"':
                    i += 1
                    col += 1
                    closed = True
                    break
                if c == "\\":
                    if i + 1 >= n:
                        break
                    nxt = source[i + 1]
                    if nxt == "x":
                        if i + 3 >= n:
                            raise CompileError([Diagnostic(
                                "SEC901", "error", "incomplete hex escape `\\xHH`",
                                Span(filename, line, col),
                            )])
                        hex_part = source[i + 2 : i + 4]
                        try:
                            buf.append(chr(int(hex_part, 16)))
                        except ValueError:
                            raise CompileError([Diagnostic(
                                "SEC901", "error", f"invalid hex escape '\\x{hex_part}'",
                                Span(filename, line, col),
                            )])
                        i += 4
                        col += 4
                        continue
                    buf.append(_decode_escape(nxt, Span(filename, line, col)))
                    i += 2
                    col += 2
                    continue
                if c == "\n":
                    raise CompileError([Diagnostic(
                        "SEC903", "error", "unterminated string literal",
                        Span(filename, sline, scol), "escape newlines as \\n",
                    )])
                buf.append(c)
                i += 1
                col += 1
            if not closed:
                raise CompileError([Diagnostic(
                    "SEC903", "error", "unterminated string literal",
                    Span(filename, sline, scol),
                )])
            push("STR", "".join(buf), sline, scol, col)
            continue

        # Integer literals (decimal, 0b..., 0x...)
        if ch.isdigit():
            sline, scol = line, col
            start = i
            if ch == "0" and i + 1 < n and source[i + 1] in "bB":
                i += 2
                col += 2
                dstart = i
                while i < n and source[i] in "01_":
                    i += 1
                    col += 1
                if i == dstart:
                    raise CompileError([Diagnostic(
                        "SEC904", "error", "empty binary literal",
                        Span(filename, sline, scol),
                    )])
            elif ch == "0" and i + 1 < n and source[i + 1] in "xX":
                i += 2
                col += 2
                dstart = i
                while i < n and (source[i] in "0123456789abcdefABCDEF_"):
                    i += 1
                    col += 1
                if i == dstart:
                    raise CompileError([Diagnostic(
                        "SEC904", "error", "empty hex literal",
                        Span(filename, sline, scol),
                    )])
            else:
                while i < n and (source[i].isdigit() or source[i] == "_"):
                    i += 1
                    col += 1
            push("INT", source[start:i], sline, scol, col)
            continue

        # Identifiers / keywords
        if ch.isalpha() or ch == "_":
            sline, scol = line, col
            start = i
            while i < n and (source[i].isalnum() or source[i] == "_"):
                i += 1
                col += 1
            word = source[start:i]
            kind = "KW" if word in KEYWORDS else "IDENT"
            push(kind, word, sline, scol, col)
            continue

        # Multi-character operators
        matched = False
        for op in MULTI_OPS:
            if source.startswith(op, i):
                push("OP", op, line, col, col + len(op))
                i += len(op)
                col += len(op)
                matched = True
                break
        if matched:
            continue

        if ch in SINGLE_OPS:
            push("OP", ch, line, col, col + 1)
            i += 1
            col += 1
            continue

        raise CompileError([Diagnostic(
            "SEC905", "error", f"unexpected character {ch!r}",
            Span(filename, line, col),
        )])

    push("EOF", "", line, col, col)
    return tokens
