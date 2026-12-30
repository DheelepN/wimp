// SPDX-License-Identifier: MIT OR Apache-2.0
//! Recursive-descent parser for WIMP (`wimp-core::parser`) with DoS depth/node caps.

use crate::ast::{
    Endianness, Expr, FnDecl, MatchArm, PacketDecl, PacketOption, PacketOptionVal, Param, Program,
    Stmt, StructDecl, StructField, TypeRef,
};
use crate::{Diagnostic, Span, TokKind, Token, MAX_AST_DEPTH, MAX_AST_NODES};

const PACKET_ACTIONS: &[&str] = &[
    "end",
    "reject",
    "require",
    "charge",
    "record_label_start",
    "jump",
    "seek",
];

pub struct Parser<'a> {
    tokens: &'a [Token],
    filename: String,
    pos: usize,
    depth: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    pub fn new(tokens: &'a [Token], filename: &str) -> Self {
        Self {
            tokens,
            filename: filename.to_string(),
            pos: 0,
            depth: 0,
            nodes: 0,
        }
    }

    fn cur(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .or_else(|| self.tokens.last())
            .expect("token stream always contains EOF")
    }

    fn peek(&self, offset: usize) -> &Token {
        self.tokens
            .get(self.pos.saturating_add(offset))
            .or_else(|| self.tokens.last())
            .expect("token stream always contains EOF")
    }

    fn advance(&mut self) -> Token {
        let tok = self.cur().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn at_op(&self, op: &str) -> bool {
        self.cur().kind == TokKind::Op && self.cur().value == op
    }

    fn at_ident(&self, word: &str) -> bool {
        self.cur().kind == TokKind::Ident && self.cur().value == word
    }

    fn eat_op(&mut self, op: &str) -> Option<Token> {
        if self.at_op(op) {
            Some(self.advance())
        } else {
            None
        }
    }

    fn eat_ident(&mut self, word: &str) -> Option<Token> {
        if self.at_ident(word) {
            Some(self.advance())
        } else {
            None
        }
    }

    fn expect_op(&mut self, op: &str, msg: Option<&str>) -> Result<Token, Diagnostic> {
        if self.at_op(op) {
            return Ok(self.advance());
        }
        let tok = self.cur().clone();
        let code = if (matches!(op, "}" | ")" | "]") && tok.kind == TokKind::Eof)
            || (matches!(tok.value.as_str(), "}" | ")" | "]") && tok.kind == TokKind::Op)
        {
            "SEC913"
        } else {
            "SEC910"
        };
        let message = match msg {
            Some(m) => m.to_string(),
            None => format!("expected `{op}`, found `{}`", tok_label(&tok)),
        };
        Err(Diagnostic {
            code,
            severity: "error",
            message,
            span: tok.span,
            hint: None,
        })
    }

    fn expect_ident(&mut self, msg: &str) -> Result<Token, Diagnostic> {
        if self.cur().kind == TokKind::Ident {
            return Ok(self.advance());
        }
        let tok = self.cur().clone();
        Err(Diagnostic {
            code: "SEC910",
            severity: "error",
            message: format!("{msg}, found `{}`", tok_label(&tok)),
            span: tok.span,
            hint: None,
        })
    }

    fn expect_word(&mut self, word: &str, msg: &str) -> Result<Token, Diagnostic> {
        if self.at_ident(word) {
            return Ok(self.advance());
        }
        let tok = self.cur().clone();
        Err(Diagnostic {
            code: "SEC910",
            severity: "error",
            message: format!("{msg}, found `{}`", tok_label(&tok)),
            span: tok.span,
            hint: None,
        })
    }

    fn enter(&mut self, span: &Span) -> Result<(), Diagnostic> {
        self.depth = self.depth.saturating_add(1);
        self.nodes = self.nodes.saturating_add(1);
        if self.depth > MAX_AST_DEPTH {
            return Err(Diagnostic {
                code: "SEC906",
                severity: "error",
                message: format!("nesting depth exceeds limit ({MAX_AST_DEPTH})"),
                span: span.clone(),
                hint: Some("flatten deeply nested blocks or expressions"),
            });
        }
        if self.nodes > MAX_AST_NODES {
            return Err(Diagnostic {
                code: "SEC906",
                severity: "error",
                message: format!("AST node budget exceeded ({MAX_AST_NODES})"),
                span: span.clone(),
                hint: Some("split large specs into smaller modules"),
            });
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    pub fn parse_program(&mut self) -> Result<Program, Diagnostic> {
        let mut prog = Program {
            filename: self.filename.clone(),
            packets: Vec::new(),
            structs: Vec::new(),
            functions: Vec::new(),
        };
        while self.cur().kind != TokKind::Eof {
            if self.at_op("@") {
                let derives = self.parse_derive_attr()?;
                self.expect_word("struct", "only `struct` supports `@derive(...)`")?;
                prog.structs.push(self.parse_struct(derives)?);
            } else if self.at_ident("wire") {
                prog.packets.push(self.parse_packet()?);
            } else if self.eat_ident("struct").is_some() {
                prog.structs.push(self.parse_struct(Vec::new())?);
            } else if self.at_ident("guard") {
                prog.functions.push(self.parse_fn()?);
            } else if self.at_ident("packet") {
                let tok = self.cur().clone();
                return Err(Diagnostic {
                    code: "SEC911",
                    severity: "error",
                    message: "legacy keyword `packet` was removed; use `wire Name [be|le, cap N, strict] { ... }`".into(),
                    span: tok.span,
                    hint: Some("replace `packet Name (...)` with `wire Name [...]`"),
                });
            } else if self.at_ident("fn") {
                let tok = self.cur().clone();
                return Err(Diagnostic {
                    code: "SEC911",
                    severity: "error",
                    message: "legacy keyword `fn` was removed; use `guard name(...) { ... }`".into(),
                    span: tok.span,
                    hint: Some("replace `fn` with `guard`"),
                });
            } else {
                let tok = self.cur().clone();
                let code = if tok.kind == TokKind::Op && matches!(tok.value.as_str(), "}" | ")" | "]")
                {
                    "SEC913"
                } else {
                    "SEC911"
                };
                return Err(Diagnostic {
                    code,
                    severity: "error",
                    message: format!(
                        "expected top-level `wire`, `struct`, or `guard`, found `{}`",
                        tok_label(&tok)
                    ),
                    span: tok.span,
                    hint: None,
                });
            }
        }
        Ok(prog)
    }

    fn parse_derive_attr(&mut self) -> Result<Vec<String>, Diagnostic> {
        self.expect_op("@", None)?;
        self.expect_word("derive", "expected `derive` after `@`")?;
        self.expect_op("(", None)?;
        let mut derives = Vec::new();
        while self.eat_op(")").is_none() {
            let name = self.expect_ident("expected derive trait name")?.value;
            derives.push(name);
            if self.eat_op(",").is_none() {
                self.expect_op(")", None)?;
                break;
            }
        }
        Ok(derives)
    }

    fn parse_struct(&mut self, derives: Vec<String>) -> Result<StructDecl, Diagnostic> {
        let name_tok = self.expect_ident("expected struct name")?;
        self.enter(&name_tok.span)?;
        let res = (|| {
            self.expect_op("{", None)?;
            let mut fields = Vec::new();
            while self.eat_op("}").is_none() {
                let mut is_redacted = false;
                if self.eat_op("@").is_some() {
                    self.expect_word("redact", "expected `@redact` attribute on struct field")?;
                    is_redacted = true;
                }
                let f_tok = self.expect_ident("expected struct field name")?;
                self.expect_op(":", None)?;
                let type_ref = self.parse_type()?;
                fields.push(StructField {
                    name: f_tok.value,
                    type_ref,
                    is_redacted,
                    span: f_tok.span,
                });
                let _ = self.eat_op(",");
                let _ = self.eat_op(";");
            }
            Ok(StructDecl {
                name: name_tok.value,
                fields,
                derives,
                span: name_tok.span,
            })
        })();
        self.leave();
        res
    }

    fn parse_packet(&mut self) -> Result<PacketDecl, Diagnostic> {
        let kw = self.advance();
        let is_wire = kw.value == "wire";
        self.enter(&kw.span)?;
        let res = (|| {
            let name_tok = self.expect_ident("expected packet/wire name")?;
            let mut options = Vec::new();
            let mut endian = Endianness::Unspecified;
            let mut canonical_mode: Option<(String, Span)> = None;
            let mut expand_budget: Option<u64> = None;
            let mut has_budget = false;
            let mut reject_trailing = true;

            let close_op = if self.at_op("(") {
                let tok = self.cur().clone();
                return Err(Diagnostic {
                    code: "SEC910",
                    severity: "error",
                    message: "legacy `(...)` wire header was removed; use bracketed `[be|le, cap N, mode]`".into(),
                    span: tok.span,
                    hint: Some("example: wire DnsHeader [be, strict, reject_trailing = true]"),
                });
            } else if self.eat_op("[").is_some() {
                Some("]")
            } else {
                None
            };

            if let Some(close) = close_op {
                while self.eat_op(close).is_none() {
                    if self.cur().kind == TokKind::Eof {
                        return Err(Diagnostic {
                            code: "SEC913",
                            severity: "error",
                            message: format!("unclosed `{close}` in wire header"),
                            span: self.cur().span.clone(),
                            hint: None,
                        });
                    }
                    let key_tok = self.cur().clone();
                    if key_tok.kind != TokKind::Ident {
                        return Err(Diagnostic {
                            code: "SEC912",
                            severity: "error",
                            message: format!("invalid wire option `{}`", tok_label(&key_tok)),
                            span: key_tok.span,
                            hint: None,
                        });
                    }
                    self.advance();
                    match key_tok.value.as_str() {
                        "big_endian" => {
                            return Err(Diagnostic {
                                code: "SEC912",
                                severity: "error",
                                message: "legacy option `big_endian` was removed; use `be`".into(),
                                span: key_tok.span,
                                hint: Some("replace `big_endian` with `be`"),
                            });
                        }
                        "little_endian" => {
                            return Err(Diagnostic {
                                code: "SEC912",
                                severity: "error",
                                message: "legacy option `little_endian` was removed; use `le`".into(),
                                span: key_tok.span,
                                hint: Some("replace `little_endian` with `le`"),
                            });
                        }
                        "expand_budget" => {
                            return Err(Diagnostic {
                                code: "SEC912",
                                severity: "error",
                                message: "legacy option `expand_budget = N` was removed; use `cap N`".into(),
                                span: key_tok.span,
                                hint: Some("replace `expand_budget = 4096` with `cap 4096`"),
                            });
                        }
                        "be" => {
                            endian = Endianness::Big;
                            options.push(PacketOption {
                                key: "endian".into(),
                                value: PacketOptionVal::Flag,
                                span: key_tok.span,
                            });
                        }
                        "le" => {
                            endian = Endianness::Little;
                            options.push(PacketOption {
                                key: "endian".into(),
                                value: PacketOptionVal::Flag,
                                span: key_tok.span,
                            });
                        }
                        "strict" | "canonical_build" | "raw_preserving" => {
                            canonical_mode = Some((key_tok.value.clone(), key_tok.span.clone()));
                            options.push(PacketOption {
                                key: "mode".into(),
                                value: PacketOptionVal::Flag,
                                span: key_tok.span,
                            });
                        }
                        "cap" => {
                            let _ = self.eat_op("=");
                            let val = self.parse_expr()?;
                            if let Expr::IntLit { value, .. } = &val {
                                expand_budget = u64::try_from(*value).ok();
                            }
                            has_budget = true;
                            options.push(PacketOption {
                                key: "expand_budget".into(),
                                value: PacketOptionVal::Expr(val),
                                span: key_tok.span,
                            });
                        }
                        other => {
                            self.expect_op("=", None)?;
                            let val = self.parse_expr()?;
                            if matches!(other, "budget" | "max_wire_len") {
                                has_budget = true;
                                if let Expr::IntLit { value, .. } = &val {
                                    expand_budget = u64::try_from(*value).ok();
                                }
                            } else if other == "mode" {
                                if let Expr::Ident { name, span } = &val {
                                    canonical_mode = Some((name.clone(), span.clone()));
                                } else if let Expr::StrLit { value, span } = &val {
                                    canonical_mode = Some((value.clone(), span.clone()));
                                } else {
                                    canonical_mode = Some(("<invalid>".into(), val.span().clone()));
                                }
                            } else if other == "reject_trailing" {
                                if let Expr::BoolLit { value, .. } = &val {
                                    reject_trailing = *value;
                                }
                            }
                            options.push(PacketOption {
                                key: other.to_string(),
                                value: PacketOptionVal::Expr(val),
                                span: key_tok.span,
                            });
                        }
                    }
                    if self.eat_op(",").is_none() {
                        self.expect_op(close, None)?;
                        break;
                    }
                }
            }
            self.expect_op("{", None)?;
            let body = self.parse_block_stmts(true)?;
            Ok(PacketDecl {
                name: name_tok.value,
                is_wire,
                options,
                endian,
                canonical_mode,
                expand_budget,
                has_budget,
                reject_trailing,
                body,
                span: kw.span,
            })
        })();
        self.leave();
        res
    }

    fn parse_fn(&mut self) -> Result<FnDecl, Diagnostic> {
        let kw = self.advance();
        let is_guard = kw.value == "guard";
        self.enter(&kw.span)?;
        let res = (|| {
            let name_tok = self.expect_ident("expected function name")?;
            self.expect_op("(", None)?;
            let mut params = Vec::new();
            while self.eat_op(")").is_none() {
                if self.cur().kind == TokKind::Eof {
                    return Err(Diagnostic {
                        code: "SEC913",
                        severity: "error",
                        message: "unclosed `(` in parameter list".into(),
                        span: self.cur().span.clone(),
                        hint: None,
                    });
                }
                let p_tok = self.expect_ident("expected parameter name")?;
                self.expect_op(":", None)?;
                let type_ref = self.parse_type()?;
                params.push(Param {
                    name: p_tok.value,
                    type_ref,
                    span: p_tok.span,
                });
                if self.eat_op(",").is_none() {
                    self.expect_op(")", None)?;
                    break;
                }
            }
            let return_type = if self.eat_op("->").is_some() {
                Some(self.parse_type()?)
            } else {
                None
            };
            self.expect_op("{", None)?;
            let body = self.parse_block_stmts(false)?;
            Ok(FnDecl {
                name: name_tok.value,
                is_guard,
                params,
                return_type,
                body,
                span: kw.span,
            })
        })();
        self.leave();
        res
    }

    fn parse_type(&mut self) -> Result<TypeRef, Diagnostic> {
        let span = self.cur().span.clone();
        let mut is_secret = false;
        let mut is_untrusted = false;
        loop {
            if self.eat_op("!").is_some() {
                is_secret = true;
            } else if self.eat_op("?").is_some() {
                is_untrusted = true;
            } else if self.at_ident("secret") {
                let tok = self.cur().clone();
                return Err(Diagnostic {
                    code: "SEC910",
                    severity: "error",
                    message: "legacy type keyword `secret` was removed; use `!T`".into(),
                    span: tok.span,
                    hint: Some("replace `secret bytes` with `!bytes`"),
                });
            } else if self.at_ident("untrusted") {
                let tok = self.cur().clone();
                return Err(Diagnostic {
                    code: "SEC910",
                    severity: "error",
                    message: "legacy type keyword `untrusted` was removed; use `?T`".into(),
                    span: tok.span,
                    hint: Some("replace `untrusted bytes` with `?bytes`"),
                });
            } else {
                break;
            }
        }
        // Array type `[T; expr]`
        if self.eat_op("[").is_some() {
            let elem_tok = self.expect_ident("expected array element type")?;
            self.expect_op(";", None)?;
            let count = self.parse_expr()?;
            self.expect_op("]", None)?;
            return Ok(TypeRef {
                name: elem_tok.value,
                params: Vec::new(),
                is_untrusted,
                is_secret,
                array_len: Some(Box::new(count)),
                span,
            });
        }
        let base_tok = self.expect_ident("expected type name")?;
        let mut params = Vec::new();
        if self.eat_op("<").is_some() {
            while self.eat_op(">").is_none() {
                params.push(self.parse_type()?);
                if self.eat_op(",").is_none() {
                    self.expect_op(">", None)?;
                    break;
                }
            }
        }
        let array_len = if base_tok.value == "bytes" && self.eat_op("[").is_some() {
            let len_expr = self.parse_expr()?;
            self.expect_op("]", None)?;
            Some(Box::new(len_expr))
        } else {
            None
        };
        Ok(TypeRef {
            name: base_tok.value,
            params,
            is_untrusted,
            is_secret,
            array_len,
            span,
        })
    }

    fn parse_block_stmts(&mut self, in_packet: bool) -> Result<Vec<Stmt>, Diagnostic> {
        let mut stmts = Vec::new();
        while self.eat_op("}").is_none() {
            if self.cur().kind == TokKind::Eof {
                return Err(Diagnostic {
                    code: "SEC913",
                    severity: "error",
                    message: "unclosed `{` before EOF".into(),
                    span: self.cur().span.clone(),
                    hint: None,
                });
            }
            stmts.push(self.parse_stmt(in_packet)?);
            let _ = self.eat_op(";");
        }
        Ok(stmts)
    }

    fn parse_stmt(&mut self, in_packet: bool) -> Result<Stmt, Diagnostic> {
        let tok = self.cur().clone();
        self.enter(&tok.span)?;
        let res = (|| {
            if tok.kind == TokKind::Ident {
                match tok.value.as_str() {
                    "let" | "var" => {
                        return self.parse_binding();
                    }
                    "secret" | "untrusted" => {
                        return Err(Diagnostic {
                            code: "SEC910",
                            severity: "error",
                            message: format!(
                                "legacy binding keyword `{}` was removed; use `let x: {} = ...`",
                                tok.value,
                                if tok.value == "secret" { "!T" } else { "?T" }
                            ),
                            span: tok.span,
                            hint: Some("example: let k: !bytes = env.secret(\"K\")"),
                        });
                    }
                    "return" => {
                        self.advance();
                        let val = if self.at_op("}")
                            || self.at_op(";")
                            || self.cur().kind == TokKind::Eof
                        {
                            None
                        } else {
                            Some(self.parse_expr()?)
                        };
                        return Ok(Stmt::Return {
                            value: val,
                            span: tok.span,
                        });
                    }
                    "if" => return self.parse_if(in_packet),
                    "unsafe" => {
                        self.advance();
                        self.expect_op("{", None)?;
                        let body = self.parse_block_stmts(in_packet)?;
                        return Ok(Stmt::Unsafe {
                            body,
                            span: tok.span,
                        });
                    }
                    "repeat" => {
                        self.advance();
                        self.expect_op("{", None)?;
                        let body = self.parse_block_stmts(in_packet)?;
                        return Ok(Stmt::Repeat {
                            body,
                            span: tok.span,
                        });
                    }
                    "match" => return self.parse_match(in_packet),
                    "sink" => {
                        self.advance();
                        let kind_tok =
                            self.expect_ident("expected sink target (`exec`, `log`, `print`, `csv`, `http`, `sql`, or `fs`)")?;
                        match kind_tok.value.as_str() {
                            "exec" => {
                                let target = self.parse_primary()?;
                                let arg = self.parse_expr()?;
                                return Ok(Stmt::Sink {
                                    kind: "exec".into(),
                                    target: Some(target),
                                    arg,
                                    span: tok.span,
                                });
                            }
                            "log" | "print" | "csv" | "http" | "sql" | "fs" => {
                                let arg = self.parse_expr()?;
                                return Ok(Stmt::Sink {
                                    kind: kind_tok.value,
                                    target: None,
                                    arg,
                                    span: tok.span,
                                });
                            }
                            other => {
                                return Err(Diagnostic {
                                    code: "SEC911",
                                    severity: "error",
                                    message: format!("unknown sink kind `{other}`"),
                                    span: kind_tok.span,
                                    hint: Some("use `sink exec`, `sink log`, `sink print`, `sink csv`, `sink http`, `sink sql`, or `sink fs`"),
                                });
                            }
                        }
                    }
                    other if in_packet && PACKET_ACTIONS.contains(&other) => {
                        self.advance();
                        let mut args = Vec::new();
                        if self.eat_op("(").is_some() {
                            while self.eat_op(")").is_none() {
                                args.push(self.parse_expr()?);
                                if self.eat_op(",").is_none() {
                                    self.expect_op(")", None)?;
                                    break;
                                }
                            }
                        }
                        return Ok(Stmt::PacketAction {
                            action: other.to_string(),
                            args,
                            span: tok.span,
                        });
                    }
                    _ => {}
                }
                if in_packet && self.peek(1).kind == TokKind::Op && self.peek(1).value == ":" {
                    let f_tok = self.advance();
                    self.advance(); // ':'
                    let type_ref = self.parse_type()?;
                    return Ok(Stmt::PacketField {
                        name: f_tok.value,
                        type_ref,
                        span: f_tok.span,
                    });
                }
                if self.peek(1).kind == TokKind::Op
                    && matches!(self.peek(1).value.as_str(), "=" | ":=" | "+=" | "-=")
                {
                    let n_tok = self.advance();
                    let op_tok = self.advance();
                    let value = self.parse_expr()?;
                    return Ok(Stmt::Assign {
                        name: n_tok.value,
                        op: op_tok.value,
                        value,
                        span: n_tok.span,
                    });
                }
            }
            let expr = self.parse_expr()?;
            Ok(Stmt::Expr {
                expr,
                span: tok.span,
            })
        })();
        self.leave();
        res
    }

    fn parse_binding(&mut self) -> Result<Stmt, Diagnostic> {
        let span = self.cur().span.clone();
        let is_mut = if self.eat_ident("var").is_some() {
            true
        } else {
            let _ = self.eat_ident("let");
            false
        };
        if self.at_ident("secret") || self.at_ident("untrusted") {
            let tok = self.cur().clone();
            return Err(Diagnostic {
                code: "SEC910",
                severity: "error",
                message: format!(
                    "legacy binding keyword `{}` was removed; use `let name: {} = ...`",
                    tok.value,
                    if tok.value == "secret" { "!T" } else { "?T" }
                ),
                span: tok.span,
                hint: Some("example: let k: !bytes = env.secret(\"K\")"),
            });
        }
        let name_tok = self.expect_ident("expected variable name")?;
        let type_ann = if self.eat_op(":").is_some() {
            Some(self.parse_type()?)
        } else {
            None
        };
        self.expect_op("=", None)?;
        let value = self.parse_expr()?;
        Ok(Stmt::Let {
            name: name_tok.value,
            is_secret: false,
            is_untrusted: false,
            is_mut,
            type_ann,
            value,
            span,
        })
    }

    fn parse_if(&mut self, in_packet: bool) -> Result<Stmt, Diagnostic> {
        let kw = self.expect_word("if", "expected `if`")?;
        let cond = self.parse_expr()?;
        self.expect_op("{", None)?;
        let then_body = self.parse_block_stmts(in_packet)?;
        let mut else_body = Vec::new();
        if self.eat_ident("else").is_some() {
            if self.at_ident("if") {
                else_body.push(self.parse_if(in_packet)?);
            } else {
                self.expect_op("{", None)?;
                else_body = self.parse_block_stmts(in_packet)?;
            }
        }
        Ok(Stmt::If {
            cond,
            then_body,
            else_body,
            span: kw.span,
        })
    }

    fn parse_match(&mut self, in_packet: bool) -> Result<Stmt, Diagnostic> {
        let kw = self.expect_word("match", "expected `match`")?;
        let expr = self.parse_expr()?;
        self.expect_op("{", None)?;
        let mut arms = Vec::new();
        while self.eat_op("}").is_none() {
            if self.cur().kind == TokKind::Eof {
                return Err(Diagnostic {
                    code: "SEC913",
                    severity: "error",
                    message: "unclosed `{` in `match`".into(),
                    span: self.cur().span.clone(),
                    hint: None,
                });
            }
            let arm_span = self.cur().span.clone();
            let pattern = if self.eat_ident("_").is_some() {
                None
            } else {
                Some(self.parse_expr()?)
            };
            self.expect_op("=>", None)?;
            let body = if self.eat_op("{").is_some() {
                self.parse_block_stmts(in_packet)?
            } else {
                vec![self.parse_stmt(in_packet)?]
            };
            arms.push(MatchArm {
                pattern,
                body,
                span: arm_span,
            });
            let _ = self.eat_op(",");
        }
        Ok(Stmt::Match {
            expr,
            arms,
            span: kw.span,
        })
    }

    // ---------- Expressions ----------

    fn parse_expr(&mut self) -> Result<Expr, Diagnostic> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<Expr, Diagnostic> {
        let mut expr = self.parse_and()?;
        while self.eat_op("||").is_some() {
            let right = self.parse_and()?;
            let span = expr.span().clone();
            expr = Expr::BinaryExpr {
                op: "||".into(),
                left: Box::new(expr),
                right: Box::new(right),
                span,
            };
        }
        Ok(expr)
    }

    fn parse_and(&mut self) -> Result<Expr, Diagnostic> {
        let mut expr = self.parse_cmp()?;
        while self.eat_op("&&").is_some() {
            let right = self.parse_cmp()?;
            let span = expr.span().clone();
            expr = Expr::BinaryExpr {
                op: "&&".into(),
                left: Box::new(expr),
                right: Box::new(right),
                span,
            };
        }
        Ok(expr)
    }

    fn parse_cmp(&mut self) -> Result<Expr, Diagnostic> {
        let mut expr = self.parse_add()?;
        loop {
            let op = if self.cur().kind == TokKind::Op
                && matches!(
                    self.cur().value.as_str(),
                    "==" | "!=" | "<" | "<=" | ">" | ">="
                ) {
                Some(self.advance().value)
            } else if self.eat_ident("in").is_some() {
                Some("in".into())
            } else {
                None
            };
            let Some(op) = op else { break };
            let right = self.parse_add()?;
            let span = expr.span().clone();
            expr = Expr::BinaryExpr {
                op,
                left: Box::new(expr),
                right: Box::new(right),
                span,
            };
        }
        Ok(expr)
    }

    fn parse_add(&mut self) -> Result<Expr, Diagnostic> {
        let mut expr = self.parse_mul()?;
        while self.cur().kind == TokKind::Op && matches!(self.cur().value.as_str(), "+" | "-") {
            let op = self.advance().value;
            let right = self.parse_mul()?;
            let span = expr.span().clone();
            expr = Expr::BinaryExpr {
                op,
                left: Box::new(expr),
                right: Box::new(right),
                span,
            };
        }
        Ok(expr)
    }

    fn parse_mul(&mut self) -> Result<Expr, Diagnostic> {
        let mut expr = self.parse_shift()?;
        while self.cur().kind == TokKind::Op && matches!(self.cur().value.as_str(), "*" | "/" | "%")
        {
            let op = self.advance().value;
            let right = self.parse_shift()?;
            let span = expr.span().clone();
            expr = Expr::BinaryExpr {
                op,
                left: Box::new(expr),
                right: Box::new(right),
                span,
            };
        }
        Ok(expr)
    }

    fn parse_shift(&mut self) -> Result<Expr, Diagnostic> {
        let mut expr = self.parse_unary()?;
        while self.cur().kind == TokKind::Op
            && matches!(self.cur().value.as_str(), "<<" | ">>" | "&" | "|")
        {
            let op = self.advance().value;
            let right = self.parse_unary()?;
            let span = expr.span().clone();
            expr = Expr::BinaryExpr {
                op,
                left: Box::new(expr),
                right: Box::new(right),
                span,
            };
        }
        Ok(expr)
    }

    fn parse_unary(&mut self) -> Result<Expr, Diagnostic> {
        if self.cur().kind == TokKind::Op && matches!(self.cur().value.as_str(), "!" | "-") {
            let tok = self.advance();
            let operand = self.parse_unary()?;
            return Ok(Expr::UnaryExpr {
                op: tok.value,
                operand: Box::new(operand),
                span: tok.span,
            });
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<Expr, Diagnostic> {
        let mut expr = self.parse_primary()?;
        loop {
            if self.eat_op(".").is_some() {
                let f_tok = self.expect_ident("expected field or method name after `.`")?;
                expr = Expr::FieldAccess {
                    target: Box::new(expr),
                    name: f_tok.value,
                    span: f_tok.span,
                };
            } else if self.eat_op("[").is_some() {
                let idx = self.parse_expr()?;
                self.expect_op("]", None)?;
                let span = expr.span().clone();
                expr = Expr::IndexExpr {
                    target: Box::new(expr),
                    index: Box::new(idx),
                    span,
                };
            } else if self.eat_op("(").is_some() {
                let mut args = Vec::new();
                let mut kwargs = Vec::new();
                while self.eat_op(")").is_none() {
                    if self.cur().kind == TokKind::Ident
                        && self.peek(1).kind == TokKind::Op
                        && self.peek(1).value == ":"
                    {
                        let k = self.advance().value;
                        self.advance(); // ':'
                        let v = self.parse_expr()?;
                        kwargs.push((k, v));
                    } else {
                        args.push(self.parse_expr()?);
                    }
                    if self.eat_op(",").is_none() {
                        self.expect_op(")", None)?;
                        break;
                    }
                }
                let span = expr.span().clone();
                expr = Expr::CallExpr {
                    callee: Box::new(expr),
                    args,
                    kwargs,
                    span,
                };
            } else if self.eat_op("?").is_some() {
                let span = expr.span().clone();
                expr = Expr::TryExpr {
                    value: Box::new(expr),
                    span,
                };
            } else if self.eat_op("|>").is_some() {
                let stage = self.expect_ident("expected `parse` or `verify` after `|>`")?;
                let target = self.expect_ident("expected layout or validator name after pipeline stage")?;
                if !matches!(stage.value.as_str(), "parse" | "verify") {
                    return Err(Diagnostic {
                        code: "SEC911",
                        severity: "error",
                        message: format!("unknown pipeline stage `{}`", stage.value),
                        span: stage.span,
                        hint: Some("use `|> parse Layout` or `|> verify Validator`"),
                    });
                }
                expr = Expr::PipeExpr {
                    input: Box::new(expr),
                    stage: stage.value,
                    target: target.value,
                    span: stage.span,
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, Diagnostic> {
        let tok = self.cur().clone();
        self.enter(&tok.span)?;
        let res = (|| match tok.kind {
            TokKind::Int => {
                self.advance();
                let value = parse_int_literal(&tok.value, &tok.span)?;
                Ok(Expr::IntLit {
                    value,
                    raw: tok.value,
                    span: tok.span,
                })
            }
            TokKind::Str => {
                self.advance();
                Ok(Expr::StrLit {
                    value: tok.value,
                    span: tok.span,
                })
            }
            TokKind::Ident => match tok.value.as_str() {
                "true" => {
                    self.advance();
                    Ok(Expr::BoolLit {
                        value: true,
                        span: tok.span,
                    })
                }
                "false" => {
                    self.advance();
                    Ok(Expr::BoolLit {
                        value: false,
                        span: tok.span,
                    })
                }
                "none" => {
                    self.advance();
                    Ok(Expr::NoneLit { span: tok.span })
                }
                "unseal" => {
                    self.advance();
                    let val = self.parse_expr()?;
                    let reason = if self.eat_ident("because").is_some() {
                        self.parse_expr()?
                    } else {
                        Expr::StrLit {
                            value: String::new(),
                            span: tok.span.clone(),
                        }
                    };
                    Ok(Expr::RevealExpr {
                        value: Box::new(val),
                        reason: Box::new(reason),
                        is_unseal: true,
                        span: tok.span,
                    })
                }
                "reveal" => Err(Diagnostic {
                    code: "SEC911",
                    severity: "error",
                    message: "legacy `reveal()` was removed; use `unseal expr because \"reason\"`".into(),
                    span: tok.span,
                    hint: Some("example: unseal api_key because \"outbound auth header\""),
                }),
                _ => {
                    self.advance();
                    if self.eat_op("::").is_some() {
                        let sub = self.expect_ident("expected item name after `::`")?;
                        Ok(Expr::FieldAccess {
                            target: Box::new(Expr::Ident {
                                name: tok.value,
                                span: tok.span.clone(),
                            }),
                            name: sub.value,
                            span: tok.span,
                        })
                    } else {
                        Ok(Expr::Ident {
                            name: tok.value,
                            span: tok.span,
                        })
                    }
                }
            },
            TokKind::Op if tok.value == "(" => {
                self.advance();
                let inner = self.parse_expr()?;
                self.expect_op(")", None)?;
                Ok(inner)
            }
            TokKind::Op if tok.value == "[" => {
                self.advance();
                let mut elements = Vec::new();
                while self.eat_op("]").is_none() {
                    elements.push(self.parse_expr()?);
                    if self.eat_op(",").is_none() {
                        self.expect_op("]", None)?;
                        break;
                    }
                }
                Ok(Expr::ListLit {
                    elements,
                    span: tok.span,
                })
            }
            _ => {
                let code = if tok.kind == TokKind::Op && matches!(tok.value.as_str(), "}" | ")" | "]")
                {
                    "SEC913"
                } else {
                    "SEC914"
                };
                Err(Diagnostic {
                    code,
                    severity: "error",
                    message: format!("unexpected token `{}` in expression", tok_label(&tok)),
                    span: tok.span,
                    hint: None,
                })
            }
        })();
        self.leave();
        res
    }
}

fn tok_label(tok: &Token) -> String {
    if tok.kind == TokKind::Eof {
        "EOF".to_string()
    } else {
        tok.value.clone()
    }
}

fn parse_int_literal(raw: &str, span: &Span) -> Result<u128, Diagnostic> {
    let cleaned: String = raw.chars().filter(|c| *c != '_').collect();
    let parsed = if let Some(h) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        u128::from_str_radix(h, 16)
    } else if let Some(b) = cleaned
        .strip_prefix("0b")
        .or_else(|| cleaned.strip_prefix("0B"))
    {
        u128::from_str_radix(b, 2)
    } else {
        cleaned.parse::<u128>()
    };
    parsed.map_err(|_| Diagnostic {
        code: "SEC904",
        severity: "error",
        message: format!("invalid or overflowing integer literal `{raw}`"),
        span: span.clone(),
        hint: None,
    })
}

pub fn parse_program(tokens: &[Token], filename: &str) -> Result<Program, Diagnostic> {
    Parser::new(tokens, filename).parse_program()
}
