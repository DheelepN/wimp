# SPDX-License-Identifier: MIT OR Apache-2.0
"""Static type, taint, secret, endianness, packet-budget, and audit checker for wimp v0.1."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .ast import (
    AssignStmt,
    BinaryExpr,
    BoolLit,
    CallExpr,
    Expr,
    ExprStmt,
    FieldAccess,
    FnDecl,
    Ident,
    IfStmt,
    IndexExpr,
    IntLit,
    LetStmt,
    ListLit,
    MatchStmt,
    NoneLit,
    PacketActionStmt,
    PacketDecl,
    PacketFieldStmt,
    Program,
    RepeatStmt,
    ReturnStmt,
    RevealExpr,
    Stmt,
    StrLit,
    StructDecl,
    TryExpr,
    TypeRef,
    UnaryExpr,
    UnsafeBlock,
)
from .diagnostics import CompileError, Diagnostic, Span

SCALAR_INTS = frozenset({"u1", "u2", "u4", "u6", "u8", "u14", "u16", "u32", "u64", "i8", "i16", "i32", "i64"})
ENDIAN_TYPES = frozenset({"be16", "be32", "be64", "le16", "le32", "le64"})
ALL_INTS = SCALAR_INTS | ENDIAN_TYPES
LOG_SCALARS = ALL_INTS | {"bool"}
BANNED_SECRET_DERIVES = frozenset({"Debug", "Display", "Serialize", "Hash", "Clone", "Copy"})
VALID_CANONICAL_MODES = frozenset({"strict", "canonical_build", "raw_preserving"})
SHELL_BINARIES = frozenset({"/bin/sh", "/bin/bash", "sh", "bash", "cmd", "cmd.exe", "powershell", "pwsh"})
ALLOWED_VALIDATORS = frozenset({
    "Hostname", "ConfinedPath", "LogSafeText", "CsvSafeCell", "AuthorizedTarget", "ServiceName",
    "StrictJson", "SafeUrl", "StrictUtf8", "EmailAddr", "PublicIpAddr", "IpAddr", "Cidr",
})


@dataclass(frozen=True)
class SymType:
    base: str
    untrusted: bool = False
    secret: bool = False
    literal: bool = False
    literal_str: str | None = None
    inner: tuple[SymType, ...] = ()

    def with_flags(self, *, untrusted: bool | None = None, secret: bool | None = None) -> SymType:
        return SymType(
            self.base,
            self.untrusted if untrusted is None else untrusted,
            self.secret if secret is None else secret,
            False if (untrusted or secret) else self.literal,
            None if (untrusted or secret) else self.literal_str,
            self.inner,
        )

    def desc(self) -> str:
        p = ""
        if self.secret:
            p += "secret "
        if self.untrusted:
            p += "untrusted "
        return f"{p}{self.base}"


def _from_typeref(t: TypeRef) -> SymType:
    base = t.name
    if base == "Result" and t.params:
        return SymType("Result", t.is_untrusted, t.is_secret, inner=tuple(_from_typeref(p) for p in t.params))
    return SymType(base, untrusted=t.is_untrusted, secret=t.is_secret)


@dataclass
class AuditEntry:
    kind: str  # "reveal" | "unsafe" | "exec" | "fs" | "net" | "ffi" | "packet"
    function: str
    span: Span
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "function": self.function,
            "span": self.span.to_dict(),
            "detail": self.detail,
        }


@dataclass
class CheckResult:
    diagnostics: list[Diagnostic]
    audit: list[AuditEntry]
    packets: list[str]
    functions: list[str]

    @property
    def ok(self) -> bool:
        return not any(d.severity == "error" for d in self.diagnostics)

    def audit_manifest(self, filename: str) -> dict[str, Any]:
        return {
            "schema": "wimp.audit.v1",
            "source": filename,
            "packets": self.packets,
            "functions": self.functions,
            "counts": {
                k: sum(1 for e in self.audit if e.kind == k)
                for k in ("reveal", "unsafe", "exec", "fs", "net", "ffi", "packet")
            },
            "entries": [e.to_dict() for e in self.audit],
        }

    def to_sarif(self, filename: str) -> dict[str, Any]:
        """SARIF 2.1.0 output for GitHub/GitLab Code Scanning & CI gates."""
        results = []
        for e in self.audit:
            if e.kind in ("reveal", "unsafe", "exec", "ffi"):
                level = "warning" if e.kind in ("reveal", "unsafe", "ffi") else "note"
                reason = e.detail.get("reason", "")
                msg = f"audit[{e.kind}] in `{e.function}`" + (f": {reason}" if reason else "")
                results.append({
                    "ruleId": f"wimp.audit.{e.kind}",
                    "level": level,
                    "message": {"text": msg},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": e.span.file},
                            "region": {
                                "startLine": e.span.line,
                                "startColumn": e.span.col,
                            },
                        }
                    }],
                })
        return {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "wimp-audit",
                        "version": "0.1.0a1",
                    }
                },
                "results": results,
            }],
        }


class TypeChecker:
    def __init__(self, program: Program, *, reveal_allowlist: set[str] | None = None):
        self.program = program
        self.reveal_allowlist = reveal_allowlist
        self.diags: list[Diagnostic] = []
        self.audit: list[AuditEntry] = []
        self.structs: dict[str, StructDecl] = {}
        self.packets: dict[str, PacketDecl] = {}
        self.functions: dict[str, FnDecl] = {}
        self.current_fn = "<top>"
        self.in_unsafe = False
        self.in_packet = False

    def _err(self, code: str, msg: str, span: Span, hint: str | None = None) -> None:
        self.diags.append(Diagnostic(code, "error", msg, span, hint))

    def _warn(self, code: str, msg: str, span: Span, hint: str | None = None) -> None:
        self.diags.append(Diagnostic(code, "warning", msg, span, hint))

    def check(self) -> CheckResult:
        for s in self.program.structs:
            if s.name in self.structs:
                self._err("SEC030", f"duplicate struct `{s.name}`", s.span)
            self.structs[s.name] = s
        for p in self.program.packets:
            if p.name in self.packets:
                self._err("SEC030", f"duplicate packet `{p.name}`", p.span)
            self.packets[p.name] = p
        for f in self.program.functions:
            if f.name in self.functions:
                self._err("SEC030", f"duplicate function `{f.name}`", f.span)
            self.functions[f.name] = f

        for s in self.program.structs:
            self._check_struct(s)
        for p in self.program.packets:
            self._check_packet(p)
        for f in self.program.functions:
            self._check_fn(f)

        return CheckResult(
            diagnostics=self.diags,
            audit=self.audit,
            packets=sorted(self.packets),
            functions=sorted(self.functions),
        )

    def _check_struct(self, s: StructDecl) -> None:
        has_secret = any(f.type_ref.is_secret for f in s.fields)
        if has_secret:
            for d in s.derives:
                if d in BANNED_SECRET_DERIVES:
                    unredacted = [f.name for f in s.fields if f.type_ref.is_secret and not f.is_redacted]
                    if d in ("Debug", "Display", "Serialize") and not unredacted:
                        continue
                    self._err(
                        "SEC018",
                        f"struct `{s.name}` contains `secret` field(s) and cannot `@derive({d})`",
                        s.span,
                        "mark secret fields `@redact` for Debug/Display/Serialize, or implement a custom non-leaking formatter",
                    )

    def _check_packet(self, p: PacketDecl) -> None:
        self.current_fn = f"packet:{p.name}"
        self.in_packet = True
        env: dict[str, SymType] = {
            "here": SymType("u64"),
            "run_start": SymType("u64"),
            "prior_label_starts": SymType("set"),
            "msg": SymType("DnsMessage"),
            "message_start": SymType("u64"),
        }
        seen_fields: set[str] = set()
        has_repeat = self._contains_repeat(p.body)
        has_budget = ("expand_budget" in p.options) or ("budget" in p.options) or ("max_wire_len" in p.options)
        raw_mode = p.options.get("mode", "strict")
        if isinstance(raw_mode, str):
            mode_val = raw_mode
        elif isinstance(raw_mode, Ident):
            mode_val = raw_mode.name
        elif isinstance(raw_mode, StrLit):
            mode_val = raw_mode.value
        else:
            mode_val = "<invalid>"
        if mode_val not in VALID_CANONICAL_MODES:
            self._err("SEC026", f"invalid canonical mode `{mode_val}`", p.span)
        reject_trailing = p.options.get("reject_trailing", True)
        if isinstance(reject_trailing, BoolLit):
            reject_trailing_bool = reject_trailing.value
        else:
            reject_trailing_bool = True

        if has_repeat and not has_budget:
            self._err(
                "SEC024",
                f"packet `{p.name}` uses `repeat` without an explicit `expand_budget`, `budget`, or `max_wire_len`",
                p.span,
                "add e.g. `expand_budget = 4096` or `max_wire_len = 255` to prevent amplification DoS",
            )

        self.audit.append(AuditEntry(
            "packet", self.current_fn, p.span,
            {
                "name": p.name,
                "endian": p.options.get("endian", "unspecified"),
                "mode": mode_val,
                "reject_trailing": reject_trailing_bool,
                "has_budget": has_budget,
            },
        ))

        for stmt in p.body:
            self._check_stmt(stmt, env, seen_fields=seen_fields)
        self.in_packet = False

    def _contains_repeat(self, stmts: list[Stmt]) -> bool:
        for s in stmts:
            if isinstance(s, RepeatStmt):
                return True
            if isinstance(s, IfStmt) and (self._contains_repeat(s.then_body) or self._contains_repeat(s.else_body)):
                return True
            if isinstance(s, MatchStmt) and any(self._contains_repeat(a.body) for a in s.arms):
                return True
        return False

    def _check_fn(self, fn: FnDecl) -> None:
        self.current_fn = fn.name
        self.in_unsafe = False
        self.in_packet = False
        env: dict[str, SymType] = {}
        for param in fn.params:
            env[param.name] = _from_typeref(param.type_ref)
        for stmt in fn.body:
            self._check_stmt(stmt, env)

    def _check_stmt(self, stmt: Stmt, env: dict[str, SymType], *, seen_fields: set[str] | None = None) -> None:
        if isinstance(stmt, PacketFieldStmt):
            if seen_fields is not None:
                if stmt.name in seen_fields:
                    self._err("SEC025", f"duplicate packet field `{stmt.name}`", stmt.span)
                seen_fields.add(stmt.name)
            if stmt.type_ref.array_len is not None:
                len_t = self._check_expr(stmt.type_ref.array_len, env)
                if len_t.secret:
                    self._err(
                        "SEC015",
                        "cannot size a packet field by a `secret` length",
                        stmt.span,
                        "length-based allocations leak secret values",
                    )
            env[stmt.name] = _from_typeref(stmt.type_ref)
            return

        if isinstance(stmt, PacketActionStmt):
            for a in stmt.args:
                self._check_expr(a, env)
            return

        if isinstance(stmt, LetStmt):
            val_t = self._check_expr(stmt.value, env)
            if stmt.is_secret:
                val_t = val_t.with_flags(secret=True)
            if stmt.is_untrusted:
                val_t = val_t.with_flags(untrusted=True)
            if stmt.type_ann is not None:
                ann_t = _from_typeref(stmt.type_ann)
                if val_t.secret and not ann_t.secret:
                    self._err(
                        "SEC016",
                        f"cannot strip `secret` from `{stmt.name}` via type annotation `{stmt.type_ann.label()}`",
                        stmt.span,
                        "use `reveal(expr, reason: \"...\")` if disclosure is intentional",
                    )
                if val_t.untrusted and not ann_t.untrusted and not self._auto_lifts(val_t, ann_t):
                    self._err(
                        "SEC002",
                        f"cannot assign `{val_t.desc()}` to `{ann_t.desc()}` without validation",
                        stmt.span,
                        f"parse explicitly, e.g. `{ann_t.base}.parse(...)`",
                    )
                if val_t.base in ENDIAN_TYPES and ann_t.base in ALL_INTS and val_t.base != ann_t.base:
                    self._err(
                        "SEC008",
                        f"endianness mismatch: cannot assign `{val_t.base}` to `{ann_t.base}` implicitly",
                        stmt.span,
                        "call `.to_host()`, `.to_be()`, or `.to_le()` explicitly",
                    )
                val_t = SymType(
                    ann_t.base,
                    untrusted=ann_t.untrusted or (val_t.untrusted and not self._auto_lifts(val_t, ann_t)),
                    secret=ann_t.secret or val_t.secret,
                )
            env[stmt.name] = val_t
            return

        if isinstance(stmt, AssignStmt):
            val_t = self._check_expr(stmt.value, env)
            if stmt.name in env:
                prev = env[stmt.name]
                if prev.secret and not val_t.secret and stmt.op == "=":
                    self._err(
                        "SEC016",
                        f"cannot overwrite `secret` binding `{stmt.name}` with non-secret value (implicit strip risk)",
                        stmt.span,
                        "bind a new non-secret variable instead",
                    )
                env[stmt.name] = SymType(
                    prev.base,
                    untrusted=prev.untrusted or val_t.untrusted,
                    secret=prev.secret or val_t.secret,
                )
            else:
                env[stmt.name] = val_t
            return

        if isinstance(stmt, ReturnStmt):
            if stmt.value is not None:
                self._check_expr(stmt.value, env)
            return

        if isinstance(stmt, ExprStmt):
            self._check_expr(stmt.expr, env)
            return

        if isinstance(stmt, IfStmt):
            cond_t = self._check_expr(stmt.cond, env)
            if cond_t.secret:
                self._err(
                    "SEC013",
                    "cannot branch on a `secret` or `secret`-derived condition",
                    stmt.cond.span,
                    "branching on secrets leaks them via control flow and timing",
                )
            then_env = dict(env)
            for s in stmt.then_body:
                self._check_stmt(s, then_env)
            else_env = dict(env)
            for s in stmt.else_body:
                self._check_stmt(s, else_env)
            return

        if isinstance(stmt, UnsafeBlock):
            self.audit.append(AuditEntry("unsafe", self.current_fn, stmt.span, {}))
            prev = self.in_unsafe
            self.in_unsafe = True
            inner_env = dict(env)
            for s in stmt.body:
                self._check_stmt(s, inner_env)
            self.in_unsafe = prev
            return

        if isinstance(stmt, RepeatStmt):
            inner_env = dict(env)
            for s in stmt.body:
                self._check_stmt(s, inner_env, seen_fields=seen_fields)
            return

        if isinstance(stmt, MatchStmt):
            scrut_t = self._check_expr(stmt.expr, env)
            if scrut_t.secret:
                self._err(
                    "SEC013",
                    "cannot `match` on a `secret` value",
                    stmt.expr.span,
                    "branching on secrets leaks them via control flow",
                )
            for arm in stmt.arms:
                arm_env = dict(env)
                for s in arm.body:
                    self._check_stmt(s, arm_env, seen_fields=seen_fields)
            return

    def _auto_lifts(self, src: SymType, dst: SymType) -> bool:
        """Sink-specific taint lattice: numeric/bool scalars auto-lift into LogSafeText / CsvSafeCell."""
        if dst.base in ("LogSafeText", "CsvSafeCell") and src.base in LOG_SCALARS and not src.secret:
            return True
        return False

    def _check_expr(self, expr: Expr, env: dict[str, SymType]) -> SymType:
        if isinstance(expr, IntLit):
            return SymType("u64", literal=True)
        if isinstance(expr, StrLit):
            return SymType("str", literal=True, literal_str=expr.value)
        if isinstance(expr, BoolLit):
            return SymType("bool", literal=True)
        if isinstance(expr, NoneLit):
            return SymType("none", literal=True)
        if isinstance(expr, ListLit):
            elem_types = [self._check_expr(e, env) for e in expr.elements]
            return SymType(
                "list",
                untrusted=any(t.untrusted for t in elem_types),
                secret=any(t.secret for t in elem_types),
                inner=tuple(elem_types),
            )
        if isinstance(expr, Ident):
            if expr.name in env:
                return env[expr.name]
            if expr.name in self.packets or expr.name in ALLOWED_VALIDATORS or expr.name in (
                "env", "net", "fs", "log", "csv", "ffi", "exec", "print", "panic", "socket",
                "explicit_eq", "trust", "exec_shell",
            ):
                return SymType(expr.name)
            # Treat unknown identifiers as opaque value rather than failing unrelated sketches
            return SymType("unknown")

        if isinstance(expr, FieldAccess):
            base_t = self._check_expr(expr.target, env)
            # Propagate secret & untrusted through real packet/struct field declarations!
            if base_t.base in self.packets:
                pdecl = self.packets[base_t.base]
                for st in pdecl.body:
                    if isinstance(st, PacketFieldStmt) and st.name == expr.name:
                        ft = _from_typeref(st.type_ref)
                        return ft.with_flags(
                            untrusted=ft.untrusted or base_t.untrusted,
                            secret=ft.secret or base_t.secret,
                        )
            if base_t.base in self.structs:
                sdecl = self.structs[base_t.base]
                for sf in sdecl.fields:
                    if sf.name == expr.name:
                        ft = _from_typeref(sf.type_ref)
                        return ft.with_flags(
                            untrusted=ft.untrusted or base_t.untrusted,
                            secret=ft.secret or base_t.secret,
                        )
            return SymType("field", untrusted=base_t.untrusted, secret=base_t.secret)

        if isinstance(expr, IndexExpr):
            target_t = self._check_expr(expr.target, env)
            idx_t = self._check_expr(expr.index, env)
            if idx_t.secret:
                self._err(
                    "SEC014",
                    "cannot index an array, slice, or map with a `secret` value",
                    expr.index.span,
                    "secret-dependent memory indexing creates cache side channels",
                )
            if idx_t.untrusted and idx_t.base not in ("BoundedIndex",):
                self._warn(
                    "SEC006",
                    "indexing with an `untrusted` expression (runtime bounds check enforced)",
                    expr.index.span,
                    "validate index range before hot loops to avoid DoS panics/errors",
                )
            return SymType("elem", untrusted=target_t.untrusted, secret=target_t.secret)

        if isinstance(expr, TryExpr):
            inner = self._check_expr(expr.value, env)
            if inner.base == "Result" and inner.inner:
                return inner.inner[0]
            return inner

        if isinstance(expr, RevealExpr):
            inner_t = self._check_expr(expr.value, env)
            if not isinstance(expr.reason, StrLit) or not expr.reason.value.strip():
                self._err(
                    "SEC019",
                    "`reveal()` requires a non-empty string literal `reason:`",
                    expr.reason.span,
                    'example: reveal(key, reason: "outbound login header")',
                )
                reason_str = ""
            else:
                reason_str = expr.reason.value
            if self.reveal_allowlist is not None and self.current_fn not in self.reveal_allowlist:
                self._err(
                    "SEC020",
                    f"`reveal()` is not permitted in `{self.current_fn}` (outside module allow-list)",
                    expr.span,
                )
            self.audit.append(AuditEntry(
                "reveal", self.current_fn, expr.span,
                {"reason": reason_str, "type": inner_t.desc()},
            ))
            return SymType(inner_t.base, untrusted=inner_t.untrusted, secret=False)

        if isinstance(expr, UnaryExpr):
            op_t = self._check_expr(expr.operand, env)
            if expr.op == "!" and op_t.secret:
                self._err("SEC013", "boolean negation on a `secret` value is disallowed", expr.span)
            return op_t

        if isinstance(expr, BinaryExpr):
            lt = self._check_expr(expr.left, env)
            rt = self._check_expr(expr.right, env)
            any_secret = lt.secret or rt.secret
            any_untrusted = lt.untrusted or rt.untrusted

            # Secret string concat / formatting
            if expr.op == "+" and any_secret and (lt.base == "str" or rt.base == "str" or lt.literal_str is not None or rt.literal_str is not None):
                self._err(
                    "SEC011",
                    "cannot concatenate or format a `secret` into a string",
                    expr.span,
                    "use `reveal(secret, reason: \"...\")` only if explicitly required",
                )
                return SymType("str", untrusted=any_untrusted, secret=True)

            # Secret comparison
            if expr.op in ("==", "!=", "<", "<=", ">", ">=") and any_secret:
                self._err(
                    "SEC012",
                    f"cannot compare `secret` values with `{expr.op}`",
                    expr.span,
                    "use `explicit_eq(a, b)` (note: v0.1 makes NO constant-time guarantee)",
                )
                return SymType("bool", secret=True)

            # Secret short-circuit boolean ops (branching)
            if expr.op in ("&&", "||") and any_secret:
                self._err(
                    "SEC013",
                    f"cannot use short-circuit `{expr.op}` on a `secret` value (implicit branch)",
                    expr.span,
                )
                return SymType("bool", secret=True)

            # Secret div/mod & variable shifts
            if expr.op in ("/", "%") and any_secret:
                self._err(
                    "SEC015",
                    f"cannot apply `{expr.op}` to a `secret` value (variable-latency timing / panic leak)",
                    expr.span,
                )
                return SymType(lt.base, untrusted=any_untrusted, secret=True)

            if expr.op in ("<<", ">>") and rt.secret:
                self._err(
                    "SEC015",
                    f"cannot shift by a `secret` shift count (`{expr.op}`)",
                    expr.span,
                )
                return SymType(lt.base, untrusted=any_untrusted, secret=True)

            # Endianness mixing
            if (
                expr.op in ("+", "-", "*", "/", "%", "==", "!=", "<", "<=", ">", ">=")
                and lt.base in ENDIAN_TYPES
                and rt.base in ENDIAN_TYPES
                and lt.base != rt.base
            ):
                self._err(
                    "SEC008",
                    f"endianness mismatch: `{lt.base}` {expr.op} `{rt.base}`",
                    expr.span,
                    "convert explicitly with `.to_host()` first",
                )

            if (
                expr.op in ("+", "-", "*", "/", "%")
                and ((lt.base in ENDIAN_TYPES and rt.base in SCALAR_INTS) or (rt.base in ENDIAN_TYPES and lt.base in SCALAR_INTS))
                and not (lt.literal or rt.literal)
            ):
                self._err(
                    "SEC008",
                    f"cannot mix endian-typed `{lt.base}` with host-order `{rt.base}`",
                    expr.span,
                    "call `.to_host()` explicitly",
                )

            res_base = "bool" if expr.op in ("==", "!=", "<", "<=", ">", ">=", "&&", "||", "in") else lt.base
            return SymType(res_base, untrusted=any_untrusted, secret=any_secret)

        if isinstance(expr, CallExpr):
            return self._check_call(expr, env)

        return SymType("unknown")

    def _check_call(self, expr: CallExpr, env: dict[str, SymType]) -> SymType:
        callee = expr.callee
        # Simple name call
        if isinstance(callee, Ident):
            name = callee.name
            if name == "trust":
                self._err(
                    "SEC001",
                    "there is no general `trust()` cast in wimp",
                    expr.span,
                    "parse untrusted data into a typed validator such as `Hostname.parse(x)?` or `ConfinedPath.parse(x)?`",
                )
                return SymType("unknown", untrusted=True)

            if name == "exec_shell":
                self._err(
                    "SEC003",
                    "`exec_shell` is forbidden: running programs has no shell form in wimp",
                    expr.span,
                    'use `exec("/abs/path", [literal_or_safe_arg, ...])`',
                )
                return SymType("Output")

            if name in ("print", "panic"):
                for a in expr.args:
                    at = self._check_expr(a, env)
                    if at.secret:
                        self._err(
                            "SEC010",
                            f"cannot pass `secret` value to `{name}()`",
                            a.span,
                            "remove secret from output or wrap in explicit audited `reveal(x, reason: \"...\")`",
                        )
                    elif at.untrusted and not at.literal and at.base not in (LOG_SCALARS | {"LogSafeText"}):
                        self._err(
                            "SEC005",
                            f"cannot pass `{at.desc()}` directly to `{name}()` (CRLF/ANSI injection risk)",
                            a.span,
                            "sanitize with `LogSafeText.from(x)` first",
                        )
                return SymType("unit")

            if name == "exec":
                self.audit.append(AuditEntry("exec", self.current_fn, expr.span, {}))
                if not expr.args:
                    self._err("SEC003", "`exec()` requires a literal executable path", expr.span)
                    return SymType("Output")
                prog_t = self._check_expr(expr.args[0], env)
                if not prog_t.literal or prog_t.base != "str":
                    self._err(
                        "SEC003",
                        "`exec()` program path must be a compile-time string literal",
                        expr.args[0].span,
                        'example: exec("/usr/bin/dig", ["-q", host, "-t", "A"])',
                    )
                elif prog_t.literal_str in SHELL_BINARIES:
                    self._err(
                        "SEC003",
                        f"`exec()` refuses shell binary `{prog_t.literal_str}`",
                        expr.args[0].span,
                        "invoke the target binary directly without a shell",
                    )
                if len(expr.args) >= 2:
                    arg_list = expr.args[1]
                    if isinstance(arg_list, ListLit):
                        for elem in arg_list.elements:
                            et = self._check_expr(elem, env)
                            if et.secret:
                                self._err("SEC010", "cannot pass `secret` in `exec()` arguments", elem.span)
                            elif et.untrusted:
                                self._err(
                                    "SEC004",
                                    f"cannot pass `{et.desc()}` as an `exec()` argument",
                                    elem.span,
                                    "validate into a safe type first, e.g. `Hostname.parse(x)?`",
                                )
                    else:
                        lt = self._check_expr(arg_list, env)
                        if lt.untrusted or lt.secret:
                            self._err("SEC004", "`exec()` argv list must contain only literals or typed safe values", arg_list.span)
                return SymType("Result", untrusted=True, inner=(SymType("Output", untrusted=True), SymType("Error")))

            if name == "explicit_eq":
                for a in expr.args:
                    self._check_expr(a, env)
                self._warn(
                    "SEC017",
                    "`explicit_eq()` is NOT constant-time guaranteed in v0.1",
                    expr.span,
                    "for production cryptography, use a vetted external constant-time library",
                )
                return SymType("bool")

            arg_types = [self._check_expr(a, env) for a in expr.args]
            # Check user-defined functions
            if name in self.functions:
                fn = self.functions[name]
                return _from_typeref(fn.return_type) if fn.return_type else SymType("unit")
            return SymType("unknown", untrusted=any(t.untrusted for t in arg_types))

        # Method / namespace call
        if isinstance(callee, FieldAccess) and isinstance(callee.target, Ident):
            ns = callee.target.name
            meth = callee.name

            # env.secret("KEY") -> secret str
            if ns == "env" and meth == "secret":
                for a in expr.args:
                    self._check_expr(a, env)
                return SymType("bytes", secret=True)
            if ns == "env" and meth == "get":
                for a in expr.args:
                    self._check_expr(a, env)
                return SymType("str", untrusted=True)

            # Packet.parse(msg) -> preserves untrusted!
            if ns in self.packets and meth == "parse":
                arg_t = self._check_expr(expr.args[0], env) if expr.args else SymType("bytes", untrusted=True)
                return SymType("Result", untrusted=arg_t.untrusted, inner=(SymType(ns, untrusted=arg_t.untrusted), SymType("Error")))

            # Typed validators: Hostname.parse(x) -> Result<Hostname, Error> (NOT untrusted!)
            if ns in ALLOWED_VALIDATORS and meth in ("parse", "from"):
                for a in expr.args:
                    at = self._check_expr(a, env)
                    if at.secret:
                        self._err(
                            "SEC010",
                            f"cannot pass `secret` to `{ns}.{meth}()`",
                            a.span,
                            "do not route secrets through host/log/path validators",
                        )
                return SymType("Result", untrusted=False, inner=(SymType(ns, untrusted=False), SymType("Error")))

            # log.* sinks
            if ns == "log":
                for a in expr.args:
                    at = self._check_expr(a, env)
                    if at.secret:
                        self._err("SEC010", f"cannot pass `secret` value to `log.{meth}()`", a.span)
                    elif at.untrusted and not at.literal and at.base not in (LOG_SCALARS | {"LogSafeText"}):
                        self._err(
                            "SEC005",
                            f"cannot pass `{at.desc()}` directly to `log.{meth}()`",
                            a.span,
                            "wrap with `LogSafeText.from(x)` (scalar ints/bools auto-lift)",
                        )
                return SymType("unit")

            # csv.* sinks
            if ns == "csv":
                for a in expr.args:
                    at = self._check_expr(a, env)
                    if at.secret:
                        self._err("SEC010", f"cannot pass `secret` value to `csv.{meth}()`", a.span)
                    elif at.untrusted and not at.literal and at.base not in (LOG_SCALARS | {"CsvSafeCell"}):
                        self._err(
                            "SEC005",
                            f"cannot pass `{at.desc()}` directly to `csv.{meth}()` (CSV formula injection risk)",
                            a.span,
                            "sanitize with `CsvSafeCell.from(x)`",
                        )
                return SymType("unit")

            # http.send(safe_url)
            if ns == "http":
                for a in expr.args:
                    at = self._check_expr(a, env)
                    if at.secret:
                        self._err("SEC010", "cannot pass `secret` value directly to `sink http`", a.span)
                    elif at.untrusted and not at.literal and at.base != "SafeUrl":
                        self._err("SEC002", "untrusted value cannot reach `sink http` without `|> verify SafeUrl`", a.span)
                return SymType("unit")

            # sql.exec(literal_query)
            if ns == "sql":
                for a in expr.args:
                    at = self._check_expr(a, env)
                    if at.secret:
                        self._err("SEC010", "cannot pass `secret` value directly to `sink sql`", a.span)
                    elif at.untrusted and not at.literal:
                        self._err("SEC002", "untrusted value cannot reach `sink sql` (SQL injection risk)", a.span)
                return SymType("unit")

            # fs.open(dir_handle, confined_path) or fs.open_sink(confined_path)
            if ns == "fs":
                self.audit.append(AuditEntry("fs", self.current_fn, expr.span, {"method": meth}))
                if meth == "open_sink" and expr.args:
                    pt = self._check_expr(expr.args[0], env)
                    if pt.secret:
                        self._err("SEC010", "cannot pass `secret` value as `sink fs` path", expr.args[0].span)
                    elif pt.untrusted and not pt.literal and pt.base != "ConfinedPath":
                        self._err("SEC007", f"`sink fs` requires `ConfinedPath`, got `{pt.desc()}`", expr.args[0].span)
                    return SymType("unit")
                if meth == "open" and len(expr.args) >= 2:
                    self._check_expr(expr.args[0], env)
                    path_t = self._check_expr(expr.args[1], env)
                    if path_t.untrusted or path_t.base != "ConfinedPath":
                        self._err(
                            "SEC007",
                            f"`fs.open()` requires `ConfinedPath`, got `{path_t.desc()}`",
                            expr.args[1].span,
                            "parse with `ConfinedPath.parse(x)?` (backed by Linux `openat2` RESOLVE_BENEATH)",
                        )
                elif meth == "read_untrusted":
                    return SymType("bytes", untrusted=True)
                return SymType("Result", untrusted=True, inner=(SymType("File"), SymType("Error")))

            # net.*
            if ns == "net":
                self.audit.append(AuditEntry("net", self.current_fn, expr.span, {"method": meth}))
                for a in expr.args:
                    self._check_expr(a, env)
                return SymType("bytes", untrusted=True)

            # ffi.* requires unsafe!
            if ns == "ffi":
                self.audit.append(AuditEntry("ffi", self.current_fn, expr.span, {"method": meth}))
                if not self.in_unsafe:
                    self._err(
                        "SEC021",
                        f"foreign call `ffi.{meth}()` is allowed only inside an `unsafe {{ ... }}` block",
                        expr.span,
                        "wrap foreign calls in `unsafe { ... }` and treat returned values as `untrusted`",
                    )
                for a in expr.args:
                    self._check_expr(a, env)
                return SymType("bytes", untrusted=True)

        # Method call on an expression (e.g., x.try_into_u16(), x.to_host(), socket.send(...))
        if isinstance(callee, FieldAccess):
            recv_t = self._check_expr(callee.target, env)
            arg_types = [self._check_expr(a, env) for a in expr.args]
            if callee.name == "to_host" and recv_t.base in ENDIAN_TYPES:
                width = recv_t.base[2:]
                return SymType(f"u{width}", untrusted=recv_t.untrusted, secret=recv_t.secret)
            if callee.name.startswith("try_into_u") or callee.name.startswith("try_into_i"):
                target_int = callee.name[len("try_into_"):]
                return SymType("Result", untrusted=recv_t.untrusted, secret=recv_t.secret,
                               inner=(SymType(target_int, untrusted=recv_t.untrusted, secret=recv_t.secret), SymType("Error")))
            if callee.name in ("clone", "copy") and recv_t.secret:
                self._err(
                    "SEC016",
                    f"cannot call `.{callee.name}()` on a `secret` value (implicit duplicate leaves stale copies)",
                    expr.span,
                )
            return SymType("unknown", untrusted=recv_t.untrusted or any(t.untrusted for t in arg_types),
                           secret=recv_t.secret or any(t.secret for t in arg_types))

        self._check_expr(callee, env)
        for a in expr.args:
            self._check_expr(a, env)
        return SymType("unknown")


def check_program(program: Program, *, reveal_allowlist: set[str] | None = None) -> CheckResult:
    return TypeChecker(program, reveal_allowlist=reveal_allowlist).check()


def check_source(source: str, filename: str = "<input>", *, reveal_allowlist: set[str] | None = None) -> CheckResult:
    from .parser import parse
    prog = parse(source, filename)
    return check_program(prog, reveal_allowlist=reveal_allowlist)
