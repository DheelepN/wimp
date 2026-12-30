# SPDX-License-Identifier: MIT OR Apache-2.0
"""Safe script-mode evaluator for `wimp run <file.wsec>`."""

from __future__ import annotations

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
    NoneLit,
    Program,
    ReturnStmt,
    RevealExpr,
    Stmt,
    StrLit,
    TryExpr,
    UnaryExpr,
    UnsafeBlock,
)
from .runtime import (
    ConfinedPath,
    CsvSafeCell,
    DnsMessage,
    Hostname,
    Http1Request,
    LogSafeText,
    Secret,
    SecError,
    TlsClientHello,
    explicit_eq,
    reveal,
)


class _ReturnSignal(Exception):
    def __init__(self, value: Any):
        self.value = value


def run_main(program: Program, *, env_vars: dict[str, str] | None = None) -> tuple[Any, list[str]]:
    """Run `fn main()` from an already typechecked Program. Returns (result, stdout_lines)."""
    funcs = {f.name: f for f in program.functions}
    if "main" not in funcs:
        raise SecError("no `fn main()` found to execute")
    stdout: list[str] = []
    env_map = env_vars if env_vars is not None else {}

    def eval_fn(fn: FnDecl, args: list[Any]) -> Any:
        scope: dict[str, Any] = {}
        for p, a in zip(fn.params, args):
            scope[p.name] = a
        try:
            for s in fn.body:
                exec_stmt(s, scope)
        except _ReturnSignal as r:
            return r.value
        return None

    def exec_stmt(s: Stmt, scope: dict[str, Any]) -> None:
        if isinstance(s, LetStmt):
            val = eval_expr(s.value, scope)
            if s.is_secret and not isinstance(val, Secret):
                val = Secret(str(val).encode("utf-8"))
            scope[s.name] = val
        elif isinstance(s, AssignStmt):
            val = eval_expr(s.value, scope)
            if s.op == "+=":
                scope[s.name] = scope[s.name] + val
            elif s.op == "-=":
                scope[s.name] = scope[s.name] - val
            else:
                scope[s.name] = val
        elif isinstance(s, ReturnStmt):
            raise _ReturnSignal(eval_expr(s.value, scope) if s.value is not None else None)
        elif isinstance(s, ExprStmt):
            eval_expr(s.expr, scope)
        elif isinstance(s, IfStmt):
            branch = s.then_body if eval_expr(s.cond, scope) else s.else_body
            for st in branch:
                exec_stmt(st, scope)
        elif isinstance(s, UnsafeBlock):
            for st in s.body:
                exec_stmt(st, scope)

    def eval_expr(e: Expr, scope: dict[str, Any]) -> Any:
        if isinstance(e, IntLit):
            return e.value
        if isinstance(e, StrLit):
            return e.value
        if isinstance(e, BoolLit):
            return e.value
        if isinstance(e, NoneLit):
            return None
        if isinstance(e, ListLit):
            return [eval_expr(x, scope) for x in e.elements]
        if isinstance(e, Ident):
            if e.name in scope:
                return scope[e.name]
            raise SecError(f"undefined variable `{e.name}`")
        if isinstance(e, FieldAccess):
            obj = eval_expr(e.target, scope)
            return getattr(obj, e.name)
        if isinstance(e, IndexExpr):
            return eval_expr(e.target, scope)[eval_expr(e.index, scope)]
        if isinstance(e, TryExpr):
            return eval_expr(e.value, scope)
        if isinstance(e, RevealExpr):
            sec = eval_expr(e.value, scope)
            reason = eval_expr(e.reason, scope)
            return reveal(sec, reason=reason)
        if isinstance(e, UnaryExpr):
            v = eval_expr(e.operand, scope)
            if e.op == "-":
                return -v
            if e.op == "!":
                return not v
        if isinstance(e, BinaryExpr):
            l = eval_expr(e.left, scope)
            r = eval_expr(e.right, scope)
            if e.op == "+":
                return l + r
            if e.op == "-":
                return l - r
            if e.op == "*":
                return l * r
            if e.op == "/":
                return l // r if isinstance(l, int) and isinstance(r, int) else l / r
            if e.op == "%":
                return l % r
            if e.op == "==":
                return l == r
            if e.op == "!=":
                return l != r
            if e.op == "<":
                return l < r
            if e.op == "<=":
                return l <= r
            if e.op == ">":
                return l > r
            if e.op == ">=":
                return l >= r
            if e.op == "&&":
                return bool(l) and bool(r)
            if e.op == "||":
                return bool(l) or bool(r)
            if e.op == "<<":
                return l << r
            if e.op == ">>":
                return l >> r
            if e.op == "&":
                return l & r
            if e.op == "|":
                return l | r
        if isinstance(e, CallExpr):
            if isinstance(e.callee, Ident):
                name = e.callee.name
                args = [eval_expr(a, scope) for a in e.args]
                if name == "print":
                    line = " ".join(
                        a.value if isinstance(a, (LogSafeText, CsvSafeCell, Hostname, ConfinedPath)) else str(a)
                        for a in args
                    )
                    stdout.append(line)
                    return None
                if name == "explicit_eq":
                    return explicit_eq(args[0], args[1])
                if name in funcs:
                    return eval_fn(funcs[name], args)
                raise SecError(f"unsupported builtin `{name}` in script mode")
            if isinstance(e.callee, FieldAccess) and isinstance(e.callee.target, Ident):
                ns, meth = e.callee.target.name, e.callee.name
                args = [eval_expr(a, scope) for a in e.args]
                if ns == "env" and meth == "secret":
                    return Secret(env_map.get(args[0], "").encode("utf-8"))
                if ns == "env" and meth == "get":
                    return env_map.get(args[0], "")
                if ns == "Hostname" and meth == "parse":
                    return Hostname.parse(args[0])
                if ns == "ConfinedPath" and meth == "parse":
                    return ConfinedPath.parse(args[0])
                if ns == "LogSafeText" and meth in ("from", "sanitize", "parse"):
                    return LogSafeText.sanitize(args[0])
                if ns == "CsvSafeCell" and meth in ("from", "sanitize", "parse"):
                    return CsvSafeCell.sanitize(args[0])
                if ns == "log":
                    line = f"[{meth.upper()}] " + " ".join(
                        a.value if isinstance(a, LogSafeText) else str(a) for a in args
                    )
                    stdout.append(line)
                    return None
                if ns == "DnsMessage" and meth == "parse":
                    return DnsMessage.parse(args[0])
                if ns == "Http1Request" and meth == "parse":
                    return Http1Request.parse(args[0])
                if ns == "TlsClientHello" and meth == "parse":
                    return TlsClientHello.parse(args[0])
            raise SecError("unsupported call target in script mode")
        raise SecError(f"unsupported expression {type(e).__name__}")

    return eval_fn(funcs["main"], []), stdout
