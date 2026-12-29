# SPDX-License-Identifier: MIT OR Apache-2.0
"""AST node definitions for seclang v0.1."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .diagnostics import Span


# ---------- Types ----------

@dataclass(frozen=True)
class TypeRef:
    name: str
    params: tuple[TypeRef, ...] = ()
    is_untrusted: bool = False
    is_secret: bool = False
    array_len: Expr | None = None
    span: Span | None = None

    def label(self) -> str:
        prefix = ""
        if self.is_secret:
            prefix += "secret "
        if self.is_untrusted:
            prefix += "untrusted "
        if self.array_len is not None:
            return f"{prefix}[{self.name}; ...]"
        if self.params:
            inner = ", ".join(p.label() for p in self.params)
            return f"{prefix}{self.name}<{inner}>"
        return f"{prefix}{self.name}"


# ---------- Expressions ----------

@dataclass
class Expr:
    span: Span


@dataclass
class IntLit(Expr):
    value: int
    raw: str


@dataclass
class StrLit(Expr):
    value: str


@dataclass
class BoolLit(Expr):
    value: bool


@dataclass
class NoneLit(Expr):
    pass


@dataclass
class Ident(Expr):
    name: str


@dataclass
class ListLit(Expr):
    elements: list[Expr]


@dataclass
class FieldAccess(Expr):
    target: Expr
    name: str


@dataclass
class IndexExpr(Expr):
    target: Expr
    index: Expr


@dataclass
class CallExpr(Expr):
    callee: Expr
    args: list[Expr]
    kwargs: dict[str, Expr] = field(default_factory=dict)


@dataclass
class RevealExpr(Expr):
    value: Expr
    reason: Expr


@dataclass
class TryExpr(Expr):
    value: Expr


@dataclass
class UnaryExpr(Expr):
    op: str
    operand: Expr


@dataclass
class BinaryExpr(Expr):
    op: str
    left: Expr
    right: Expr


# ---------- Statements ----------

@dataclass
class Stmt:
    span: Span


@dataclass
class LetStmt(Stmt):
    name: str
    is_secret: bool
    is_untrusted: bool
    is_mut: bool
    type_ann: TypeRef | None
    value: Expr


@dataclass
class AssignStmt(Stmt):
    name: str
    op: str  # "=" | ":=" | "+=" | "-="
    value: Expr


@dataclass
class ReturnStmt(Stmt):
    value: Expr | None


@dataclass
class ExprStmt(Stmt):
    expr: Expr


@dataclass
class IfStmt(Stmt):
    cond: Expr
    then_body: list[Stmt]
    else_body: list[Stmt] = field(default_factory=list)


@dataclass
class UnsafeBlock(Stmt):
    body: list[Stmt]


@dataclass
class RepeatStmt(Stmt):
    body: list[Stmt]


@dataclass
class MatchArm:
    pattern: Expr | None  # None = wildcard `_`
    body: list[Stmt]
    span: Span


@dataclass
class MatchStmt(Stmt):
    expr: Expr
    arms: list[MatchArm]


@dataclass
class PacketFieldStmt(Stmt):
    name: str
    type_ref: TypeRef


@dataclass
class PacketActionStmt(Stmt):
    action: str  # "end" | "reject" | "require" | "charge" | "record_label_start" | "jump" | "seek"
    args: list[Expr] = field(default_factory=list)


# ---------- Top-level declarations ----------

@dataclass
class Param:
    name: str
    type_ref: TypeRef
    span: Span


@dataclass
class StructField:
    name: str
    type_ref: TypeRef
    is_redacted: bool
    span: Span


@dataclass
class StructDecl:
    name: str
    fields: list[StructField]
    derives: list[str]
    span: Span


@dataclass
class PacketDecl:
    name: str
    options: dict[str, Any]
    body: list[Stmt]
    span: Span


@dataclass
class FnDecl:
    name: str
    params: list[Param]
    return_type: TypeRef | None
    body: list[Stmt]
    span: Span


@dataclass
class Program:
    filename: str
    packets: list[PacketDecl] = field(default_factory=list)
    structs: list[StructDecl] = field(default_factory=list)
    functions: list[FnDecl] = field(default_factory=list)
