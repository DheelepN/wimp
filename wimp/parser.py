# SPDX-License-Identifier: MIT OR Apache-2.0
"""Recursive-descent parser for wimp v0.1 with compiler DoS limits."""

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
    MatchArm,
    MatchStmt,
    NoneLit,
    PacketActionStmt,
    PacketDecl,
    PacketFieldStmt,
    Param,
    Program,
    RepeatStmt,
    ReturnStmt,
    RevealExpr,
    Stmt,
    StrLit,
    StructDecl,
    StructField,
    TryExpr,
    TypeRef,
    UnaryExpr,
    UnsafeBlock,
)
from .diagnostics import CompileError, Diagnostic, Span
from .lexer import Token, tokenize

MAX_AST_DEPTH = 64
MAX_AST_NODES = 10_000


class Parser:
    def __init__(self, tokens: list[Token], filename: str = "<input>"):
        self.tokens = tokens
        self.filename = filename
        self.pos = 0
        self.depth = 0
        self.nodes = 0

    def _cur(self) -> Token:
        return self.tokens[self.pos]

    def _peek(self, offset: int = 1) -> Token:
        idx = self.pos + offset
        if idx >= len(self.tokens):
            return self.tokens[-1]
        return self.tokens[idx]

    def _advance(self) -> Token:
        tok = self.tokens[self.pos]
        if self.pos < len(self.tokens) - 1:
            self.pos += 1
        return tok

    def _match(self, kind: str, value: str | None = None) -> Token | None:
        tok = self._cur()
        if tok.kind == kind and (value is None or tok.value == value):
            return self._advance()
        return None

    def _expect(self, kind: str, value: str | None = None, msg: str | None = None) -> Token:
        tok = self._cur()
        if tok.kind == kind and (value is None or tok.value == value):
            return self._advance()
        expected = value if value is not None else kind
        raise CompileError([Diagnostic(
            "SEC910", "error",
            msg or f"expected {expected!r}, found {tok.value or tok.kind!r}",
            tok.span,
        )])

    def _enter(self, span: Span) -> None:
        self.depth += 1
        self.nodes += 1
        if self.depth > MAX_AST_DEPTH:
            raise CompileError([Diagnostic(
                "SEC906", "error",
                f"nesting depth exceeds compiler limit ({MAX_AST_DEPTH})",
                span, "flatten deeply nested blocks or expressions",
            )])
        if self.nodes > MAX_AST_NODES:
            raise CompileError([Diagnostic(
                "SEC906", "error",
                f"AST node count exceeds compiler limit ({MAX_AST_NODES})",
                span, "split large specs into smaller modules",
            )])

    def _leave(self) -> None:
        self.depth -= 1

    def parse_program(self) -> Program:
        prog = Program(self.filename)
        while self._cur().kind != "EOF":
            tok = self._cur()
            if tok.kind == "OP" and tok.value == "@":
                derives = self._parse_derive_attr()
                self._expect("KW", "struct", "only `struct` supports `@derive(...)`")
                prog.structs.append(self._parse_struct(derives))
            elif tok.kind == "IDENT" and tok.value == "wire":
                prog.packets.append(self._parse_packet())
            elif tok.kind == "KW" and tok.value == "struct":
                self._advance()
                prog.structs.append(self._parse_struct([]))
            elif tok.kind == "IDENT" and tok.value == "guard":
                prog.functions.append(self._parse_fn())
            elif tok.kind == "IDENT" and tok.value == "packet":
                raise CompileError([Diagnostic(
                    "SEC911", "error",
                    "legacy keyword `packet` was removed; use `wire Name [be|le, cap N, strict] { ... }`",
                    tok.span,
                    "replace `packet Name (...)` with `wire Name [...]`",
                )])
            elif tok.kind == "IDENT" and tok.value == "fn":
                raise CompileError([Diagnostic(
                    "SEC911", "error",
                    "legacy keyword `fn` was removed; use `guard name(...) { ... }`",
                    tok.span,
                    "replace `fn` with `guard`",
                )])
            else:
                raise CompileError([Diagnostic(
                    "SEC911", "error",
                    f"expected top-level `wire`, `struct`, or `guard`, found {tok.value!r}",
                    tok.span,
                )])
        return prog

    def _parse_derive_attr(self) -> list[str]:
        self._expect("OP", "@")
        self._expect("KW", "derive")
        self._expect("OP", "(")
        derives: list[str] = []
        while not self._match("OP", ")"):
            derives.append(self._expect("IDENT", msg="expected derive trait name").value)
            if not self._match("OP", ","):
                self._expect("OP", ")")
                break
        return derives

    def _parse_struct(self, derives: list[str]) -> StructDecl:
        name_tok = self._expect("IDENT", msg="expected struct name")
        self._expect("OP", "{")
        fields: list[StructField] = []
        while not self._match("OP", "}"):
            is_redacted = False
            if self._match("OP", "@"):
                self._expect("KW", "redact", "expected `@redact` attribute on struct field")
                is_redacted = True
            f_tok = self._expect("IDENT", msg="expected field name")
            self._expect("OP", ":")
            tref = self._parse_type()
            fields.append(StructField(f_tok.value, tref, is_redacted, f_tok.span))
            self._match("OP", ",")
            self._match("OP", ";")
        return StructDecl(name_tok.value, fields, derives, name_tok.span)

    def _parse_packet(self) -> PacketDecl:
        kw = self._advance()
        self._enter(kw.span)
        try:
            name_tok = self._expect("IDENT", msg="expected wire name")
            options: dict[str, Any] = {}
            if self._cur().kind == "OP" and self._cur().value == "(":
                raise CompileError([Diagnostic(
                    "SEC910", "error",
                    "legacy `(...)` wire header was removed; use bracketed `[be|le, cap N, mode]`",
                    self._cur().span,
                    "example: wire DnsHeader [be, strict, reject_trailing = true]",
                )])
            close_tok = "]" if self._match("OP", "[") else None
            if close_tok is not None:
                while not self._match("OP", close_tok):
                    key_tok = self._cur()
                    if key_tok.kind == "IDENT" and key_tok.value == "big_endian":
                        raise CompileError([Diagnostic("SEC912", "error", "legacy option `big_endian` was removed; use `be`", key_tok.span)])
                    if key_tok.kind == "IDENT" and key_tok.value == "little_endian":
                        raise CompileError([Diagnostic("SEC912", "error", "legacy option `little_endian` was removed; use `le`", key_tok.span)])
                    if key_tok.kind == "IDENT" and key_tok.value == "expand_budget":
                        raise CompileError([Diagnostic("SEC912", "error", "legacy option `expand_budget = N` was removed; use `cap N`", key_tok.span)])
                    if (key_tok.kind == "KW" and key_tok.value in (
                        "strict", "canonical_build", "raw_preserving"
                    )) or (key_tok.kind == "IDENT" and key_tok.value in ("be", "le")):
                        self._advance()
                        if key_tok.value == "be":
                            options["endian"] = "big_endian"
                        elif key_tok.value == "le":
                            options["endian"] = "little_endian"
                        else:
                            options["mode"] = key_tok.value
                    elif key_tok.kind == "IDENT" and key_tok.value == "cap":
                        self._advance()
                        self._match("OP", "=")
                        options["expand_budget"] = self._parse_expr()
                    elif key_tok.kind == "IDENT":
                        self._advance()
                        self._expect("OP", "=")
                        val = self._parse_expr()
                        options[key_tok.value] = val
                    else:
                        raise CompileError([Diagnostic(
                            "SEC912", "error", f"invalid wire option {key_tok.value!r}", key_tok.span
                        )])
                    if not self._match("OP", ","):
                        self._expect("OP", close_tok)
                        break
            self._expect("OP", "{")
            body = self._parse_block_stmts(in_packet=True)
            return PacketDecl(name_tok.value, options, body, kw.span)
        finally:
            self._leave()

    def _parse_fn(self) -> FnDecl:
        kw = self._advance()
        self._enter(kw.span)
        try:
            name_tok = self._expect("IDENT", msg="expected function name")
            self._expect("OP", "(")
            params: list[Param] = []
            while not self._match("OP", ")"):
                p_tok = self._expect("IDENT", msg="expected parameter name")
                self._expect("OP", ":")
                p_type = self._parse_type()
                params.append(Param(p_tok.value, p_type, p_tok.span))
                if not self._match("OP", ","):
                    self._expect("OP", ")")
                    break
            ret_type = None
            if self._match("OP", "->"):
                ret_type = self._parse_type()
            self._expect("OP", "{")
            body = self._parse_block_stmts(in_packet=False)
            return FnDecl(name_tok.value, params, ret_type, body, kw.span)
        finally:
            self._leave()

    def _parse_type(self) -> TypeRef:
        span = self._cur().span
        is_secret = False
        is_untrusted = False
        while self._cur().kind == "OP" and self._cur().value in ("!", "?"):
            kw = self._advance().value
            if kw == "!":
                is_secret = True
            else:
                is_untrusted = True
        if self._cur().kind == "IDENT" and self._cur().value in ("secret", "untrusted"):
            bad = self._cur()
            sig = "!T" if bad.value == "secret" else "?T"
            raise CompileError([Diagnostic(
                "SEC910", "error",
                f"legacy type keyword `{bad.value}` was removed; use `{sig}`",
                bad.span,
            )])

        # Array type `[T; expr]`
        if self._match("OP", "["):
            elem_tok = self._expect("IDENT", msg="expected array element type")
            self._expect("OP", ";")
            count_expr = self._parse_expr()
            self._expect("OP", "]")
            return TypeRef(
                name=elem_tok.value,
                is_untrusted=is_untrusted,
                is_secret=is_secret,
                array_len=count_expr,
                span=span,
            )

        base_tok = self._expect("IDENT", msg="expected type name")
        params: list[TypeRef] = []
        if self._match("OP", "<"):
            while not self._match("OP", ">"):
                params.append(self._parse_type())
                if not self._match("OP", ","):
                    self._expect("OP", ">")
                    break
        array_len = None
        if base_tok.value == "bytes" and self._match("OP", "["):
            array_len = self._parse_expr()
            self._expect("OP", "]")
        return TypeRef(
            name=base_tok.value,
            params=tuple(params),
            is_untrusted=is_untrusted,
            is_secret=is_secret,
            array_len=array_len,
            span=span,
        )

    def _parse_block_stmts(self, *, in_packet: bool) -> list[Stmt]:
        stmts: list[Stmt] = []
        while not self._match("OP", "}"):
            if self._cur().kind == "EOF":
                raise CompileError([Diagnostic(
                    "SEC913", "error", "unexpected EOF before closing '}'", self._cur().span
                )])
            stmts.append(self._parse_stmt(in_packet=in_packet))
            self._match("OP", ";")
        return stmts

    def _parse_stmt(self, *, in_packet: bool) -> Stmt:
        tok = self._cur()
        self._enter(tok.span)
        try:
            # let / var bindings
            if tok.kind == "KW" and tok.value in ("let", "var"):
                return self._parse_binding()
            if tok.kind == "IDENT" and tok.value in ("secret", "untrusted"):
                sig = "!T" if tok.value == "secret" else "?T"
                raise CompileError([Diagnostic(
                    "SEC910", "error",
                    f"legacy binding keyword `{tok.value}` was removed; use `let name: {sig} = ...`",
                    tok.span,
                    'example: let k: !bytes = env.secret("K")',
                )])

            if tok.kind == "KW" and tok.value == "return":
                self._advance()
                nxt = self._cur()
                if (nxt.kind == "OP" and nxt.value in ("}", ";")) or nxt.kind == "EOF":
                    return ReturnStmt(tok.span, None)
                return ReturnStmt(tok.span, self._parse_expr())

            if tok.kind == "KW" and tok.value == "if":
                return self._parse_if(in_packet=in_packet)

            if tok.kind == "KW" and tok.value == "unsafe":
                self._advance()
                self._expect("OP", "{")
                return UnsafeBlock(tok.span, self._parse_block_stmts(in_packet=in_packet))

            if tok.kind == "KW" and tok.value == "repeat":
                self._advance()
                self._expect("OP", "{")
                return RepeatStmt(tok.span, self._parse_block_stmts(in_packet=in_packet))

            if tok.kind == "KW" and tok.value == "match":
                return self._parse_match(in_packet=in_packet)

            if tok.kind == "IDENT" and tok.value == "sink":
                self._advance()
                kind_tok = self._expect("IDENT", msg="expected sink target (exec|log|print|csv|http|sql|fs)")
                if kind_tok.value == "exec":
                    prog_expr = self._parse_primary()
                    argv_expr = self._parse_expr()
                    return ExprStmt(tok.span, CallExpr(tok.span, Ident(tok.span, "exec"), [prog_expr, argv_expr], {}))
                if kind_tok.value == "log":
                    arg_expr = self._parse_expr()
                    return ExprStmt(tok.span, CallExpr(tok.span, FieldAccess(tok.span, Ident(tok.span, "log"), "info"), [arg_expr], {}))
                if kind_tok.value == "print":
                    arg_expr = self._parse_expr()
                    return ExprStmt(tok.span, CallExpr(tok.span, Ident(tok.span, "print"), [arg_expr], {}))
                if kind_tok.value == "csv":
                    arg_expr = self._parse_expr()
                    return ExprStmt(tok.span, CallExpr(tok.span, FieldAccess(tok.span, Ident(tok.span, "csv"), "write"), [arg_expr], {}))
                if kind_tok.value == "http":
                    arg_expr = self._parse_expr()
                    return ExprStmt(tok.span, CallExpr(tok.span, FieldAccess(tok.span, Ident(tok.span, "http"), "send"), [arg_expr], {}))
                if kind_tok.value == "sql":
                    arg_expr = self._parse_expr()
                    return ExprStmt(tok.span, CallExpr(tok.span, FieldAccess(tok.span, Ident(tok.span, "sql"), "exec"), [arg_expr], {}))
                if kind_tok.value == "fs":
                    arg_expr = self._parse_expr()
                    return ExprStmt(tok.span, CallExpr(tok.span, FieldAccess(tok.span, Ident(tok.span, "fs"), "open_sink"), [arg_expr], {}))
                raise CompileError([Diagnostic("SEC911", "error", f"unknown sink kind {kind_tok.value!r}", kind_tok.span)])

            if in_packet and tok.kind == "KW" and tok.value in (
                "end", "reject", "require", "charge", "record_label_start", "jump", "seek"
            ):
                act = self._advance().value
                args: list[Expr] = []
                if self._match("OP", "("):
                    while not self._match("OP", ")"):
                        args.append(self._parse_expr())
                        if not self._match("OP", ","):
                            self._expect("OP", ")")
                            break
                return PacketActionStmt(tok.span, act, args)

            # Packet field `name: type`
            if in_packet and tok.kind == "IDENT" and self._peek().kind == "OP" and self._peek().value == ":":
                f_tok = self._advance()
                self._advance()  # ':'
                tref = self._parse_type()
                return PacketFieldStmt(f_tok.span, f_tok.value, tref)

            # Assignment `name = / := / += / -= expr`
            if tok.kind == "IDENT" and self._peek().kind == "OP" and self._peek().value in ("=", ":=", "+=", "-="):
                n_tok = self._advance()
                op_tok = self._advance()
                return AssignStmt(n_tok.span, n_tok.value, op_tok.value, self._parse_expr())

            return ExprStmt(tok.span, self._parse_expr())
        finally:
            self._leave()

    def _parse_binding(self) -> LetStmt:
        is_mut = False
        span = self._cur().span
        if self._match("KW", "var"):
            is_mut = True
        else:
            self._match("KW", "let")
        if self._cur().kind == "IDENT" and self._cur().value in ("secret", "untrusted"):
            bad = self._cur()
            sig = "!T" if bad.value == "secret" else "?T"
            raise CompileError([Diagnostic(
                "SEC910", "error",
                f"legacy binding keyword `{bad.value}` was removed; use `let name: {sig} = ...`",
                bad.span,
            )])
        name_tok = self._expect("IDENT", msg="expected variable name")
        t_ann = None
        if self._match("OP", ":"):
            t_ann = self._parse_type()
        self._expect("OP", "=")
        val = self._parse_expr()
        return LetStmt(span, name_tok.value, False, False, is_mut, t_ann, val)

    def _parse_if(self, *, in_packet: bool) -> IfStmt:
        kw = self._expect("KW", "if")
        cond = self._parse_expr()
        self._expect("OP", "{")
        then_body = self._parse_block_stmts(in_packet=in_packet)
        else_body: list[Stmt] = []
        if self._match("KW", "else"):
            if self._cur().kind == "KW" and self._cur().value == "if":
                else_body = [self._parse_if(in_packet=in_packet)]
            else:
                self._expect("OP", "{")
                else_body = self._parse_block_stmts(in_packet=in_packet)
        return IfStmt(kw.span, cond, then_body, else_body)

    def _parse_match(self, *, in_packet: bool) -> MatchStmt:
        kw = self._expect("KW", "match")
        expr = self._parse_expr()
        self._expect("OP", "{")
        arms: list[MatchArm] = []
        while not self._match("OP", "}"):
            arm_span = self._cur().span
            if self._cur().kind == "IDENT" and self._cur().value == "_":
                self._advance()
                pat = None
            else:
                pat = self._parse_expr()
            self._expect("OP", "=>")
            if self._match("OP", "{"):
                body = self._parse_block_stmts(in_packet=in_packet)
            else:
                body = [self._parse_stmt(in_packet=in_packet)]
            arms.append(MatchArm(pat, body, arm_span))
            self._match("OP", ",")
        return MatchStmt(kw.span, expr, arms)

    # ---------- Expression precedence ----------

    def _parse_expr(self) -> Expr:
        return self._parse_or()

    def _parse_or(self) -> Expr:
        expr = self._parse_and()
        while self._match("OP", "||"):
            right = self._parse_and()
            expr = BinaryExpr(expr.span, "||", expr, right)
        return expr

    def _parse_and(self) -> Expr:
        expr = self._parse_cmp()
        while self._match("OP", "&&"):
            right = self._parse_cmp()
            expr = BinaryExpr(expr.span, "&&", expr, right)
        return expr

    def _parse_cmp(self) -> Expr:
        expr = self._parse_add()
        while (
            (self._cur().kind == "OP" and self._cur().value in ("==", "!=", "<", "<=", ">", ">="))
            or (self._cur().kind == "KW" and self._cur().value == "in")
        ):
            op = self._advance().value
            right = self._parse_add()
            expr = BinaryExpr(expr.span, op, expr, right)
        return expr

    def _parse_add(self) -> Expr:
        expr = self._parse_mul()
        while self._cur().kind == "OP" and self._cur().value in ("+", "-"):
            op = self._advance().value
            right = self._parse_mul()
            expr = BinaryExpr(expr.span, op, expr, right)
        return expr

    def _parse_mul(self) -> Expr:
        expr = self._parse_shift()
        while self._cur().kind == "OP" and self._cur().value in ("*", "/", "%"):
            op = self._advance().value
            right = self._parse_shift()
            expr = BinaryExpr(expr.span, op, expr, right)
        return expr

    def _parse_shift(self) -> Expr:
        expr = self._parse_unary()
        while self._cur().kind == "OP" and self._cur().value in ("<<", ">>", "&", "|"):
            op = self._advance().value
            right = self._parse_unary()
            expr = BinaryExpr(expr.span, op, expr, right)
        return expr

    def _parse_unary(self) -> Expr:
        if self._cur().kind == "OP" and self._cur().value in ("!", "-"):
            tok = self._advance()
            return UnaryExpr(tok.span, tok.value, self._parse_unary())
        return self._parse_postfix()

    def _parse_postfix(self) -> Expr:
        expr = self._parse_primary()
        while True:
            if self._match("OP", "."):
                tok = self._cur()
                if tok.kind in ("IDENT", "KW"):
                    f_tok = self._advance()
                else:
                    raise CompileError([Diagnostic(
                        "SEC910", "error", "expected field or method name after '.'", tok.span
                    )])
                expr = FieldAccess(f_tok.span, expr, f_tok.value)
            elif self._match("OP", "["):
                idx = self._parse_expr()
                self._expect("OP", "]")
                expr = IndexExpr(expr.span, expr, idx)
            elif self._match("OP", "("):
                args: list[Expr] = []
                kwargs: dict[str, Expr] = {}
                while not self._match("OP", ")"):
                    if self._cur().kind == "IDENT" and self._peek().kind == "OP" and self._peek().value == ":":
                        k = self._advance().value
                        self._advance()  # ':'
                        kwargs[k] = self._parse_expr()
                    else:
                        args.append(self._parse_expr())
                    if not self._match("OP", ","):
                        self._expect("OP", ")")
                        break
                expr = CallExpr(expr.span, expr, args, kwargs)
            elif self._match("OP", "?"):
                expr = TryExpr(expr.span, expr)
            elif self._match("OP", "|>"):
                stage = self._expect("IDENT", msg="expected `parse` or `verify` after '|>'")
                target = self._expect("IDENT", msg="expected layout or validator name after pipeline stage")
                if stage.value in ("parse", "verify"):
                    call = CallExpr(stage.span, FieldAccess(stage.span, Ident(target.span, target.value), "parse"), [expr], {})
                    expr = TryExpr(stage.span, call)
                else:
                    raise CompileError([Diagnostic("SEC911", "error", f"unknown pipeline stage {stage.value!r}", stage.span)])
            else:
                break
        return expr

    def _parse_primary(self) -> Expr:
        tok = self._cur()
        self._enter(tok.span)
        try:
            if tok.kind == "INT":
                self._advance()
                clean = tok.value.replace("_", "")
                return IntLit(tok.span, int(clean, 0), tok.value)
            if tok.kind == "STR":
                self._advance()
                return StrLit(tok.span, tok.value)
            if tok.kind == "KW" and tok.value == "true":
                self._advance()
                return BoolLit(tok.span, True)
            if tok.kind == "KW" and tok.value == "false":
                self._advance()
                return BoolLit(tok.span, False)
            if tok.kind == "KW" and tok.value == "none":
                self._advance()
                return NoneLit(tok.span)
            if tok.kind == "IDENT" and tok.value == "unseal":
                self._advance()
                val = self._parse_expr()
                if self._cur().kind == "IDENT" and self._cur().value == "because":
                    self._advance()
                    reason = self._parse_expr()
                else:
                    reason = StrLit(tok.span, "")
                return RevealExpr(tok.span, val, reason)
            if tok.kind == "IDENT" and tok.value == "reveal":
                raise CompileError([Diagnostic(
                    "SEC911", "error",
                    'legacy `reveal()` was removed; use `unseal expr because "reason"`',
                    tok.span,
                    'example: unseal api_key because "outbound auth header"',
                )])
            if tok.kind == "IDENT":
                self._advance()
                if self._match("OP", "::"):
                    sub = self._expect("IDENT", msg="expected item name after '::'")
                    return FieldAccess(tok.span, Ident(tok.span, tok.value), sub.value)
                return Ident(tok.span, tok.value)
            if self._match("OP", "("):
                inner = self._parse_expr()
                self._expect("OP", ")")
                return inner
            if self._match("OP", "["):
                elems: list[Expr] = []
                while not self._match("OP", "]"):
                    elems.append(self._parse_expr())
                    if not self._match("OP", ","):
                        self._expect("OP", "]")
                        break
                return ListLit(tok.span, elems)
            raise CompileError([Diagnostic(
                "SEC914", "error", f"unexpected token {tok.value or tok.kind!r} in expression",
                tok.span,
            )])
        finally:
            self._leave()


def parse(source: str, filename: str = "<input>") -> Program:
    tokens = tokenize(source, filename)
    return Parser(tokens, filename).parse_program()
