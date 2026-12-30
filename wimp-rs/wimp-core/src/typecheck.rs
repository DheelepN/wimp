// SPDX-License-Identifier: MIT OR Apache-2.0
//! Flow-sensitive AST type, taint, secret, endianness, budget, and audit checker
//! lowering `ast::Program` into `ir::IrProgram` (`wimp-core::typecheck`).

use std::collections::{HashMap, HashSet};

use crate::ast::{Expr, FnDecl, PacketDecl, Program, Stmt, StructDecl, TypeRef};
use crate::ir::{IrField, IrFunction, IrLayout, IrMode, IrParam, IrProgram, IrStruct};
use crate::{AuditEntry, Diagnostic, Span};

const SCALAR_INTS: &[&str] = &[
    "u1", "u2", "u3", "u4", "u5", "u6", "u7", "u8", "u14", "u16", "u20", "u24", "u31", "u32",
    "u64", "i8", "i16", "i32", "i64",
];
const ENDIAN_TYPES: &[&str] = &["be16", "be32", "be64", "le16", "le32", "le64"];
const BANNED_SECRET_DERIVES: &[&str] = &["Debug", "Display", "Serialize", "Hash", "Clone", "Copy"];
const VALID_CANONICAL_MODES: &[&str] = &["strict", "canonical_build", "raw_preserving"];
const SHELL_BINARIES: &[&str] = &[
    "/bin/sh",
    "/bin/bash",
    "sh",
    "bash",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
];
const ALLOWED_VALIDATORS: &[&str] = &[
    "Hostname",
    "ConfinedPath",
    "LogSafeText",
    "CsvSafeCell",
    "AuthorizedTarget",
    "ServiceName",
    "StrictJson",
    "SafeUrl",
    "StrictUtf8",
    "EmailAddr",
    "PublicIpAddr",
    "IpAddr",
    "Cidr",
];

fn is_scalar_int(ty: &str) -> bool {
    SCALAR_INTS.contains(&ty)
}

fn is_endian_type(ty: &str) -> bool {
    ENDIAN_TYPES.contains(&ty)
}

fn is_log_scalar(ty: &str) -> bool {
    ty == "bool" || is_scalar_int(ty) || is_endian_type(ty)
}

#[derive(Debug, Clone)]
struct SymType {
    base: String,
    untrusted: bool,
    secret: bool,
    literal: bool,
    literal_str: Option<String>,
    inner: Vec<SymType>,
}

impl SymType {
    fn plain(base: &str) -> Self {
        Self {
            base: base.to_string(),
            untrusted: false,
            secret: false,
            literal: false,
            literal_str: None,
            inner: Vec::new(),
        }
    }

    fn from_typeref(t: &TypeRef) -> Self {
        let inner = if t.name == "Result" {
            t.params.iter().map(SymType::from_typeref).collect()
        } else {
            Vec::new()
        };
        Self {
            base: t.name.clone(),
            untrusted: t.is_untrusted,
            secret: t.is_secret,
            literal: false,
            literal_str: None,
            inner,
        }
    }

    fn with_flags(&self, untrusted: Option<bool>, secret: Option<bool>) -> Self {
        let u = untrusted.unwrap_or(self.untrusted);
        let s = secret.unwrap_or(self.secret);
        let clear_lit = untrusted == Some(true) || secret == Some(true);
        Self {
            base: self.base.clone(),
            untrusted: u,
            secret: s,
            literal: if clear_lit { false } else { self.literal },
            literal_str: if clear_lit {
                None
            } else {
                self.literal_str.clone()
            },
            inner: self.inner.clone(),
        }
    }

    fn desc(&self) -> String {
        let mut s = String::new();
        if self.secret {
            s.push_str("secret ");
        }
        if self.untrusted {
            s.push_str("untrusted ");
        }
        s.push_str(&self.base);
        s
    }
}

fn auto_lifts(src: &SymType, dst: &SymType) -> bool {
    matches!(dst.base.as_str(), "LogSafeText" | "CsvSafeCell")
        && is_log_scalar(&src.base)
        && !src.secret
}

fn contains_repeat(stmts: &[Stmt]) -> bool {
    for s in stmts {
        match s {
            Stmt::Repeat { .. } => return true,
            Stmt::If {
                then_body,
                else_body,
                ..
            } if contains_repeat(then_body) || contains_repeat(else_body) => return true,
            Stmt::Match { arms, .. } if arms.iter().any(|a| contains_repeat(&a.body)) => {
                return true
            }
            Stmt::Unsafe { body, .. } if contains_repeat(body) => return true,
            _ => {}
        }
    }
    false
}

fn collect_packet_ir_fields(stmts: &[Stmt], out: &mut Vec<IrField>) {
    for s in stmts {
        if let Stmt::PacketField { name, type_ref, .. } = s {
            out.push(IrField {
                name: name.clone(),
                type_name: type_ref.name.clone(),
                is_array: type_ref.array_len.is_some(),
                is_secret: type_ref.is_secret,
                is_untrusted: type_ref.is_untrusted,
                is_redacted: false,
            });
        }
    }
}

fn lookup_packet_field(decl: &PacketDecl, field: &str) -> Option<TypeRef> {
    fn search<'a>(stmts: &'a [Stmt], field: &str) -> Option<&'a TypeRef> {
        for s in stmts {
            match s {
                Stmt::PacketField { name, type_ref, .. } if name == field => return Some(type_ref),
                Stmt::Repeat { body, .. } | Stmt::Unsafe { body, .. } => {
                    if let Some(t) = search(body, field) {
                        return Some(t);
                    }
                }
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    if let Some(t) = search(then_body, field).or_else(|| search(else_body, field)) {
                        return Some(t);
                    }
                }
                Stmt::Match { arms, .. } => {
                    for a in arms {
                        if let Some(t) = search(&a.body, field) {
                            return Some(t);
                        }
                    }
                }
                _ => {}
            }
        }
        None
    }
    search(&decl.body, field).cloned()
}

struct Checker<'a> {
    program: &'a Program,
    reveal_allowlist: Option<&'a [&'a str]>,
    diags: Vec<Diagnostic>,
    audit: Vec<AuditEntry>,
    structs: HashMap<&'a str, &'a StructDecl>,
    packets: HashMap<&'a str, &'a PacketDecl>,
    functions: HashMap<&'a str, &'a FnDecl>,
    current_fn: String,
    in_unsafe: bool,
}

impl<'a> Checker<'a> {
    fn new(program: &'a Program, reveal_allowlist: Option<&'a [&'a str]>) -> Self {
        Self {
            program,
            reveal_allowlist,
            diags: Vec::new(),
            audit: Vec::new(),
            structs: HashMap::new(),
            packets: HashMap::new(),
            functions: HashMap::new(),
            current_fn: "<top>".to_string(),
            in_unsafe: false,
        }
    }

    fn err(&mut self, code: &'static str, message: String, span: &Span, hint: Option<&'static str>) {
        self.diags.push(Diagnostic {
            code,
            severity: "error",
            message,
            span: span.clone(),
            hint,
        });
    }

    fn warn(&mut self, code: &'static str, message: String, span: &Span, hint: Option<&'static str>) {
        self.diags.push(Diagnostic {
            code,
            severity: "warning",
            message,
            span: span.clone(),
            hint,
        });
    }

    fn run(mut self) -> IrProgram {
        let mut ir_structs = Vec::with_capacity(self.program.structs.len());
        let mut ir_layouts = Vec::with_capacity(self.program.packets.len());
        let mut ir_functions = Vec::with_capacity(self.program.functions.len());

        for s in &self.program.structs {
            if self.structs.contains_key(s.name.as_str()) {
                self.err("SEC030", format!("duplicate struct `{}`", s.name), &s.span, None);
            }
            self.structs.insert(s.name.as_str(), s);
        }
        for p in &self.program.packets {
            if self.packets.contains_key(p.name.as_str()) {
                self.err("SEC030", format!("duplicate packet `{}`", p.name), &p.span, None);
            }
            self.packets.insert(p.name.as_str(), p);
        }
        for f in &self.program.functions {
            if self.functions.contains_key(f.name.as_str()) {
                self.err("SEC030", format!("duplicate function `{}`", f.name), &f.span, None);
            }
            self.functions.insert(f.name.as_str(), f);
        }

        for s in &self.program.structs {
            self.check_struct(s);
            ir_structs.push(IrStruct {
                name: s.name.clone(),
                derives: s.derives.clone(),
                fields: s
                    .fields
                    .iter()
                    .map(|f| IrField {
                        name: f.name.clone(),
                        type_name: f.type_ref.name.clone(),
                        is_array: f.type_ref.array_len.is_some(),
                        is_secret: f.type_ref.is_secret,
                        is_untrusted: f.type_ref.is_untrusted,
                        is_redacted: f.is_redacted,
                    })
                    .collect(),
                span: s.span.clone(),
            });
        }

        for p in &self.program.packets {
            let layout = self.check_packet(p);
            ir_layouts.push(layout);
        }

        for f in &self.program.functions {
            self.check_fn(f);
            ir_functions.push(IrFunction {
                name: f.name.clone(),
                is_guard: f.is_guard,
                params: f
                    .params
                    .iter()
                    .map(|p| IrParam {
                        name: p.name.clone(),
                        type_label: p.type_ref.label(),
                        is_untrusted: p.type_ref.is_untrusted,
                        is_secret: p.type_ref.is_secret,
                    })
                    .collect(),
                return_type: f.return_type.as_ref().map(TypeRef::label),
                span: f.span.clone(),
            });
        }

        IrProgram {
            filename: self.program.filename.clone(),
            layouts: ir_layouts,
            structs: ir_structs,
            functions: ir_functions,
            audit: self.audit,
            diagnostics: self.diags,
        }
    }

    fn check_struct(&mut self, s: &StructDecl) {
        let has_secret = s.fields.iter().any(|f| f.type_ref.is_secret);
        if !has_secret {
            return;
        }
        let has_unredacted = s
            .fields
            .iter()
            .any(|f| f.type_ref.is_secret && !f.is_redacted);
        for d in &s.derives {
            if BANNED_SECRET_DERIVES.contains(&d.as_str()) {
                let redact_ok =
                    matches!(d.as_str(), "Debug" | "Display" | "Serialize") && !has_unredacted;
                if !redact_ok {
                    self.err(
                        "SEC018",
                        format!("struct `{}` contains `secret` and cannot `@derive({d})`", s.name),
                        &s.span,
                        Some("mark secret fields `@redact` or write a custom formatter"),
                    );
                }
            }
        }
    }

    fn check_packet(&mut self, p: &PacketDecl) -> IrLayout {
        self.current_fn = format!("packet:{}", p.name);
        self.in_unsafe = false;
        let mut env: HashMap<String, SymType> = HashMap::new();
        env.insert("here".into(), SymType::plain("u64"));
        env.insert("run_start".into(), SymType::plain("u64"));
        env.insert("prior_label_starts".into(), SymType::plain("set"));
        env.insert("msg".into(), SymType::plain("DnsMessage"));
        env.insert("message_start".into(), SymType::plain("u64"));

        let mut seen_fields: HashSet<String> = HashSet::new();
        let has_repeat = contains_repeat(&p.body);

        let mode = match &p.canonical_mode {
            Some((mv, mspan)) => {
                if !VALID_CANONICAL_MODES.contains(&mv.as_str()) {
                    self.err(
                        "SEC026",
                        format!(
                            "invalid canonical mode `{mv}` (expected strict, canonical_build, or raw_preserving)"
                        ),
                        mspan,
                        Some("use mode = strict, canonical_build, or raw_preserving"),
                    );
                    IrMode::Strict
                } else {
                    match mv.as_str() {
                        "canonical_build" => IrMode::CanonicalBuild,
                        "raw_preserving" => IrMode::RawPreserving,
                        _ => IrMode::Strict,
                    }
                }
            }
            None => IrMode::Strict,
        };

        if has_repeat && !p.has_budget {
            self.err(
                "SEC024",
                format!(
                    "packet `{}` uses `repeat` without `expand_budget`, `budget`, or `max_wire_len`",
                    p.name
                ),
                &p.span,
                Some("add `expand_budget = 4096` or `cap 4096` to bound DoS expansion"),
            );
        }

        self.audit.push(AuditEntry {
            kind: "packet",
            function: self.current_fn.clone(),
            span: p.span.clone(),
            detail: format!("mode={}", mode.as_str()),
        });

        for stmt in &p.body {
            self.check_stmt(stmt, &mut env, Some(&mut seen_fields));
        }

        let mut fields = Vec::new();
        collect_packet_ir_fields(&p.body, &mut fields);

        IrLayout {
            name: p.name.clone(),
            is_wire: p.is_wire,
            endian: p.endian.clone(),
            mode,
            expand_budget: p.expand_budget,
            has_budget: p.has_budget,
            reject_trailing: p.reject_trailing,
            has_repeat,
            fields,
            span: p.span.clone(),
        }
    }

    fn check_fn(&mut self, f: &FnDecl) {
        self.current_fn = f.name.clone();
        self.in_unsafe = false;
        let mut env: HashMap<String, SymType> = HashMap::new();
        for p in &f.params {
            env.insert(p.name.clone(), SymType::from_typeref(&p.type_ref));
        }
        for stmt in &f.body {
            self.check_stmt(stmt, &mut env, None);
        }
    }

    fn check_stmt(
        &mut self,
        stmt: &Stmt,
        env: &mut HashMap<String, SymType>,
        mut seen_fields: Option<&mut HashSet<String>>,
    ) {
        match stmt {
            Stmt::PacketField {
                name,
                type_ref,
                span,
            } => {
                if let Some(seen) = seen_fields.as_deref_mut() {
                    if !seen.insert(name.clone()) {
                        self.err(
                            "SEC025",
                            format!("duplicate packet field `{name}`"),
                            span,
                            None,
                        );
                    }
                }
                if let Some(len_expr) = &type_ref.array_len {
                    let lt = self.check_expr(len_expr, env);
                    if lt.secret {
                        self.err(
                            "SEC015",
                            "cannot size a packet field by a `secret` length".into(),
                            span,
                            Some("length-based allocations leak secret values"),
                        );
                    }
                }
                env.insert(name.clone(), SymType::from_typeref(type_ref));
            }
            Stmt::PacketAction { args, .. } => {
                for a in args {
                    self.check_expr(a, env);
                }
            }
            Stmt::Let {
                name,
                is_secret,
                is_untrusted,
                type_ann,
                value,
                span,
                ..
            } => {
                let mut val_t = self.check_expr(value, env);
                if *is_secret {
                    val_t = val_t.with_flags(None, Some(true));
                }
                if *is_untrusted {
                    val_t = val_t.with_flags(Some(true), None);
                }
                if let Some(ann) = type_ann {
                    let ann_t = SymType::from_typeref(ann);
                    if val_t.secret && !ann_t.secret {
                        self.err(
                            "SEC016",
                            format!("cannot strip `secret` from `{name}` via non-secret annotation"),
                            span,
                            Some("use `reveal(x, reason: \"...\")` or keep the `!`/`secret` annotation"),
                        );
                    }
                    if val_t.untrusted && !ann_t.untrusted && !auto_lifts(&val_t, &ann_t) {
                        self.err(
                            "SEC002",
                            format!("cannot assign `{}` to `{}` without validation", val_t.desc(), ann_t.desc()),
                            span,
                            Some("parse explicitly with a typed validator"),
                        );
                    }
                    if is_endian_type(&val_t.base)
                        && (is_scalar_int(&ann_t.base) || is_endian_type(&ann_t.base))
                        && val_t.base != ann_t.base
                    {
                        self.err(
                            "SEC008",
                            format!("endianness mismatch: cannot assign `{}` to `{}` implicitly", val_t.base, ann_t.base),
                            span,
                            Some("call `.to_host()`, `.to_be()`, or `.to_le()` explicitly"),
                        );
                    }
                    val_t = SymType {
                        base: ann_t.base.clone(),
                        untrusted: ann_t.untrusted
                            || (val_t.untrusted && !auto_lifts(&val_t, &ann_t)),
                        secret: ann_t.secret || val_t.secret,
                        literal: false,
                        literal_str: None,
                        inner: ann_t.inner,
                    };
                }
                env.insert(name.clone(), val_t);
            }
            Stmt::Assign {
                name,
                op,
                value,
                span,
            } => {
                let val_t = self.check_expr(value, env);
                if let Some(prev) = env.get(name).cloned() {
                    if prev.secret && !val_t.secret && op == "=" {
                        self.err(
                            "SEC016",
                            format!("cannot overwrite `secret` `{name}` with a non-secret value"),
                            span,
                            Some("bind a new non-secret variable instead"),
                        );
                    }
                    env.insert(
                        name.clone(),
                        SymType {
                            base: prev.base,
                            untrusted: prev.untrusted || val_t.untrusted,
                            secret: prev.secret || val_t.secret,
                            literal: false,
                            literal_str: None,
                            inner: prev.inner,
                        },
                    );
                } else {
                    env.insert(name.clone(), val_t);
                }
            }
            Stmt::Return { value, .. } => {
                if let Some(v) = value {
                    self.check_expr(v, env);
                }
            }
            Stmt::Expr { expr, .. } => {
                self.check_expr(expr, env);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let ct = self.check_expr(cond, env);
                if ct.secret {
                    self.err(
                        "SEC013",
                        "cannot `if` on a `secret` condition (control-flow/timing leak)".into(),
                        cond.span(),
                        Some("avoid branching on secrets"),
                    );
                }
                let mut then_env = env.clone();
                for s in then_body {
                    self.check_stmt(s, &mut then_env, seen_fields.as_deref_mut());
                }
                let mut else_env = env.clone();
                for s in else_body {
                    self.check_stmt(s, &mut else_env, seen_fields.as_deref_mut());
                }
            }
            Stmt::Unsafe { body, span } => {
                self.audit.push(AuditEntry {
                    kind: "unsafe",
                    function: self.current_fn.clone(),
                    span: span.clone(),
                    detail: String::new(),
                });
                let prev = self.in_unsafe;
                self.in_unsafe = true;
                let mut inner_env = env.clone();
                for s in body {
                    self.check_stmt(s, &mut inner_env, seen_fields.as_deref_mut());
                }
                self.in_unsafe = prev;
            }
            Stmt::Repeat { body, .. } => {
                let mut inner_env = env.clone();
                for s in body {
                    self.check_stmt(s, &mut inner_env, seen_fields.as_deref_mut());
                }
            }
            Stmt::Match { expr, arms, .. } => {
                let st = self.check_expr(expr, env);
                if st.secret {
                    self.err(
                        "SEC013",
                        "cannot `match` on a `secret` value (control-flow/timing leak)".into(),
                        expr.span(),
                        Some("avoid branching on secrets"),
                    );
                }
                for arm in arms {
                    let mut arm_env = env.clone();
                    for s in &arm.body {
                        self.check_stmt(s, &mut arm_env, seen_fields.as_deref_mut());
                    }
                }
            }
            Stmt::Sink {
                kind,
                target,
                arg,
                span,
            } => self.check_sink(kind, target.as_ref(), arg, span, env),
        }
    }

    fn check_sink(
        &mut self,
        kind: &str,
        target: Option<&Expr>,
        arg: &Expr,
        span: &Span,
        env: &HashMap<String, SymType>,
    ) {
        match kind {
            "exec" => {
                self.audit.push(AuditEntry {
                    kind: "exec",
                    function: self.current_fn.clone(),
                    span: span.clone(),
                    detail: "sink".into(),
                });
                if let Some(t) = target {
                    let tt = self.check_expr(t, env);
                    if !tt.literal
                        || tt.base != "str"
                        || tt
                            .literal_str
                            .as_deref()
                            .is_some_and(|s| SHELL_BINARIES.contains(&s))
                    {
                        self.err(
                            "SEC003",
                            "`sink exec` requires a non-shell string literal binary path".into(),
                            t.span(),
                            Some("example: sink exec \"/usr/bin/dig\" [\"-q\", host]"),
                        );
                    }
                }
                match arg {
                    Expr::ListLit { elements, .. } => {
                        for elem in elements {
                            let et = self.check_expr(elem, env);
                            if et.secret {
                                self.err(
                                    "SEC010",
                                    "cannot pass `secret` value in `sink exec` argv".into(),
                                    elem.span(),
                                    Some("never pass secrets in argv"),
                                );
                            } else if et.untrusted {
                                self.err(
                                    "SEC002",
                                    "untrusted value cannot reach `sink exec` without `|> verify ...`".into(),
                                    elem.span(),
                                    Some("pipe through `|> verify Hostname` first"),
                                );
                            }
                        }
                    }
                    other => {
                        let at = self.check_expr(other, env);
                        if at.secret {
                            self.err(
                                "SEC010",
                                "cannot pass `secret` value in `sink exec` argv".into(),
                                other.span(),
                                None,
                            );
                        } else if at.untrusted {
                            self.err(
                                "SEC002",
                                "untrusted value cannot reach `sink exec` without `|> verify ...`".into(),
                                other.span(),
                                Some("pipe through `|> verify Hostname` first"),
                            );
                        }
                    }
                }
            }
            "log" => {
                let at = self.check_expr(arg, env);
                if at.secret {
                    self.err(
                        "SEC010",
                        "cannot pass `secret` value to `sink log`".into(),
                        arg.span(),
                        Some("remove secret or explicitly `unseal` with a reason"),
                    );
                } else if at.untrusted && !at.literal && !is_log_scalar(&at.base) && at.base != "LogSafeText" {
                    self.err(
                        "SEC002",
                        "untrusted value cannot reach `sink log` without `|> verify LogSafeText`".into(),
                        arg.span(),
                        Some("pipe through `|> verify LogSafeText` first"),
                    );
                }
            }
            "print" => {
                let at = self.check_expr(arg, env);
                if at.secret {
                    self.err(
                        "SEC010",
                        "cannot pass `secret` value to `sink print`".into(),
                        arg.span(),
                        Some("remove secret or explicitly `unseal` with a reason"),
                    );
                } else if at.untrusted && !at.literal && !is_log_scalar(&at.base) && at.base != "LogSafeText" {
                    self.err(
                        "SEC005",
                        "cannot pass untrusted value directly to `sink print`".into(),
                        arg.span(),
                        Some("pipe through `|> verify LogSafeText` first"),
                    );
                }
            }
            "csv" => {
                let at = self.check_expr(arg, env);
                if at.secret {
                    self.err(
                        "SEC010",
                        "cannot pass `secret` value to `sink csv`".into(),
                        arg.span(),
                        Some("remove secret or explicitly `unseal` with a reason"),
                    );
                } else if at.untrusted && !at.literal && !is_log_scalar(&at.base) && at.base != "CsvSafeCell" {
                    self.err(
                        "SEC005",
                        "cannot pass untrusted value directly to `sink csv` (CSV formula injection risk)".into(),
                        arg.span(),
                        Some("pipe through `|> verify CsvSafeCell` first"),
                    );
                }
            }
            "http" => {
                let at = self.check_expr(arg, env);
                if at.secret {
                    self.err(
                        "SEC010",
                        "cannot pass `secret` value directly to `sink http`".into(),
                        arg.span(),
                        Some("explicitly `unseal` with a reason before sending outbound"),
                    );
                } else if at.untrusted && !at.literal && at.base != "SafeUrl" {
                    self.err(
                        "SEC002",
                        "untrusted value cannot reach `sink http` without `|> verify SafeUrl` (SSRF risk)".into(),
                        arg.span(),
                        Some("pipe through `|> verify SafeUrl` first"),
                    );
                }
            }
            "sql" => {
                let at = self.check_expr(arg, env);
                if at.secret {
                    self.err(
                        "SEC010",
                        "cannot pass `secret` value directly to `sink sql`".into(),
                        arg.span(),
                        Some("never interpolate secrets into SQL queries"),
                    );
                } else if at.untrusted && !at.literal {
                    self.err(
                        "SEC002",
                        "untrusted value cannot reach `sink sql` (SQL injection risk; use compile-time literal query)".into(),
                        arg.span(),
                        Some("pass a literal SQL template with bound parameters"),
                    );
                }
            }
            "fs" => {
                self.audit.push(AuditEntry {
                    kind: "fs",
                    function: self.current_fn.clone(),
                    span: span.clone(),
                    detail: "sink".into(),
                });
                let at = self.check_expr(arg, env);
                if at.secret {
                    self.err(
                        "SEC010",
                        "cannot pass `secret` value as `sink fs` path".into(),
                        arg.span(),
                        Some("never derive filesystem paths from secrets"),
                    );
                } else if at.untrusted && !at.literal && at.base != "ConfinedPath" {
                    self.err(
                        "SEC007",
                        "untrusted path cannot reach `sink fs` without `|> verify ConfinedPath`".into(),
                        arg.span(),
                        Some("pipe through `|> verify ConfinedPath` first"),
                    );
                }
            }
            _ => {}
        }
    }

    fn check_expr(&mut self, expr: &Expr, env: &HashMap<String, SymType>) -> SymType {
        match expr {
            Expr::IntLit { .. } => SymType {
                base: "u64".into(),
                literal: true,
                ..SymType::plain("u64")
            },
            Expr::StrLit { value, .. } => SymType {
                base: "str".into(),
                literal: true,
                literal_str: Some(value.clone()),
                ..SymType::plain("str")
            },
            Expr::BoolLit { .. } => SymType {
                base: "bool".into(),
                literal: true,
                ..SymType::plain("bool")
            },
            Expr::NoneLit { .. } => SymType {
                base: "none".into(),
                literal: true,
                ..SymType::plain("none")
            },
            Expr::ListLit { elements, .. } => {
                let types: Vec<SymType> = elements.iter().map(|e| self.check_expr(e, env)).collect();
                SymType {
                    base: "list".into(),
                    untrusted: types.iter().any(|t| t.untrusted),
                    secret: types.iter().any(|t| t.secret),
                    literal: false,
                    literal_str: None,
                    inner: types,
                }
            }
            Expr::Ident { name, .. } => {
                if let Some(sym) = env.get(name) {
                    return sym.clone();
                }
                if self.packets.contains_key(name.as_str())
                    || ALLOWED_VALIDATORS.contains(&name.as_str())
                    || matches!(
                        name.as_str(),
                        "env"
                            | "net"
                            | "fs"
                            | "log"
                            | "csv"
                            | "ffi"
                            | "exec"
                            | "print"
                            | "panic"
                            | "socket"
                            | "explicit_eq"
                            | "trust"
                            | "exec_shell"
                    )
                {
                    return SymType::plain(name);
                }
                SymType::plain("unknown")
            }
            Expr::FieldAccess { target, name, .. } => {
                let base_t = self.check_expr(target, env);
                if let Some(pdecl) = self.packets.get(base_t.base.as_str()) {
                    if let Some(ft_ref) = lookup_packet_field(pdecl, name) {
                        let ft = SymType::from_typeref(&ft_ref);
                        return ft.with_flags(
                            Some(ft.untrusted || base_t.untrusted),
                            Some(ft.secret || base_t.secret),
                        );
                    }
                }
                if let Some(sdecl) = self.structs.get(base_t.base.as_str()) {
                    if let Some(sf) = sdecl.fields.iter().find(|f| f.name == *name) {
                        let ft = SymType::from_typeref(&sf.type_ref);
                        return ft.with_flags(
                            Some(ft.untrusted || base_t.untrusted),
                            Some(ft.secret || base_t.secret),
                        );
                    }
                }
                SymType::plain("field").with_flags(Some(base_t.untrusted), Some(base_t.secret))
            }
            Expr::IndexExpr { target, index, .. } => {
                let target_t = self.check_expr(target, env);
                let idx_t = self.check_expr(index, env);
                if idx_t.secret {
                    self.err(
                        "SEC014",
                        "cannot index with a `secret` value (cache side-channel risk)".into(),
                        index.span(),
                        None,
                    );
                } else if idx_t.untrusted && idx_t.base != "BoundedIndex" {
                    self.warn(
                        "SEC006",
                        "indexing with an `untrusted` expression (runtime bounds check enforced)".into(),
                        index.span(),
                        Some("validate index range before hot loops"),
                    );
                }
                SymType::plain("elem").with_flags(Some(target_t.untrusted), Some(target_t.secret))
            }
            Expr::TryExpr { value, .. } => {
                let inner = self.check_expr(value, env);
                if inner.base == "Result" {
                    if let Some(ok_t) = inner.inner.first() {
                        return ok_t.clone();
                    }
                }
                inner
            }
            Expr::PipeExpr {
                input,
                stage,
                target,
                span,
            } => {
                let in_t = self.check_expr(input, env);
                if stage == "parse" {
                    return SymType {
                        base: target.clone(),
                        untrusted: in_t.untrusted,
                        secret: in_t.secret,
                        literal: false,
                        literal_str: None,
                        inner: Vec::new(),
                    };
                }
                // stage == "verify"
                if in_t.secret {
                    self.err(
                        "SEC010",
                        format!("cannot pass `secret` through `|> verify {target}`"),
                        span,
                        Some("do not route secrets through host/log/path validators"),
                    );
                }
                if ALLOWED_VALIDATORS.contains(&target.as_str()) {
                    SymType::plain(target)
                } else {
                    self.err(
                        "SEC001",
                        format!("unknown validator `{target}` in `|> verify {target}`"),
                        span,
                        Some("use Hostname, ConfinedPath, LogSafeText, CsvSafeCell, AuthorizedTarget, or ServiceName"),
                    );
                    in_t
                }
            }
            Expr::RevealExpr {
                value,
                reason,
                is_unseal,
                span,
            } => {
                let inner_t = self.check_expr(value, env);
                let reason_str = match reason.as_ref() {
                    Expr::StrLit { value, .. } if !value.trim().is_empty() => value.clone(),
                    _ => {
                        let msg = if *is_unseal {
                            "`unseal` requires `because \"non-empty reason\"`".into()
                        } else {
                            "`reveal()` requires a non-empty string literal `reason:`".into()
                        };
                        let hint = if *is_unseal {
                            Some("example: unseal api_key because \"outbound auth header\"")
                        } else {
                            None
                        };
                        self.err("SEC019", msg, span, hint);
                        String::new()
                    }
                };
                if let Some(allow) = self.reveal_allowlist {
                    if !allow.contains(&self.current_fn.as_str()) {
                        let label = if *is_unseal { "unseal" } else { "reveal()" };
                        self.err(
                            "SEC020",
                            format!("`{label}` is not permitted in `{}` (outside allow-list)", self.current_fn),
                            span,
                            None,
                        );
                    }
                }
                self.audit.push(AuditEntry {
                    kind: "reveal",
                    function: self.current_fn.clone(),
                    span: span.clone(),
                    detail: reason_str,
                });
                SymType {
                    base: inner_t.base,
                    untrusted: inner_t.untrusted,
                    secret: false,
                    literal: false,
                    literal_str: None,
                    inner: inner_t.inner,
                }
            }
            Expr::UnaryExpr { op, operand, span } => {
                let ot = self.check_expr(operand, env);
                if op == "!" && ot.secret {
                    self.err(
                        "SEC013",
                        "boolean negation on a `secret` value is disallowed".into(),
                        span,
                        None,
                    );
                }
                ot
            }
            Expr::BinaryExpr {
                op,
                left,
                right,
                span,
            } => {
                let lt = self.check_expr(left, env);
                let rt = self.check_expr(right, env);
                let any_secret = lt.secret || rt.secret;
                let any_untrusted = lt.untrusted || rt.untrusted;

                if op == "+"
                    && any_secret
                    && (lt.base == "str"
                        || rt.base == "str"
                        || lt.literal_str.is_some()
                        || rt.literal_str.is_some())
                {
                    self.err(
                        "SEC011",
                        "cannot concatenate or format a `secret` into a string".into(),
                        span,
                        Some("use explicit audited `reveal()`/`unseal` only if required"),
                    );
                    return SymType::plain("str")
                        .with_flags(Some(any_untrusted), Some(true));
                }

                if matches!(op.as_str(), "==" | "!=" | "<" | "<=" | ">" | ">=") && any_secret {
                    self.err(
                        "SEC012",
                        format!("disallowed operator `{op}` on `secret`"),
                        span,
                        Some("do not compare secrets directly"),
                    );
                    return SymType::plain("bool").with_flags(None, Some(true));
                }

                if matches!(op.as_str(), "&&" | "||") && any_secret {
                    self.err(
                        "SEC013",
                        format!("short-circuit `{op}` on `secret` leaks via control flow"),
                        span,
                        None,
                    );
                    return SymType::plain("bool").with_flags(None, Some(true));
                }

                if matches!(op.as_str(), "/" | "%") && any_secret {
                    self.err(
                        "SEC015",
                        format!("disallowed operator `{op}` on `secret`"),
                        span,
                        Some("division/modulo on secrets risks timing/panic leaks"),
                    );
                    return SymType::plain(&lt.base)
                        .with_flags(Some(any_untrusted), Some(true));
                }

                if matches!(op.as_str(), "<<" | ">>") && rt.secret {
                    self.err(
                        "SEC015",
                        format!("cannot shift by a `secret` shift count (`{op}`)"),
                        span,
                        None,
                    );
                    return SymType::plain(&lt.base)
                        .with_flags(Some(any_untrusted), Some(true));
                }

                if matches!(
                    op.as_str(),
                    "+" | "-" | "*" | "/" | "%" | "==" | "!=" | "<" | "<=" | ">" | ">="
                ) && is_endian_type(&lt.base)
                    && is_endian_type(&rt.base)
                    && lt.base != rt.base
                {
                    self.err(
                        "SEC008",
                        format!("endianness mismatch `{}` {op} `{}`", lt.base, rt.base),
                        span,
                        Some("call `.to_host()` explicitly"),
                    );
                }

                if matches!(op.as_str(), "+" | "-" | "*" | "/" | "%")
                    && ((is_endian_type(&lt.base) && is_scalar_int(&rt.base))
                        || (is_endian_type(&rt.base) && is_scalar_int(&lt.base)))
                    && !(lt.literal || rt.literal)
                {
                    self.err(
                        "SEC008",
                        format!("cannot mix endian-typed `{}` with host-order `{}`", lt.base, rt.base),
                        span,
                        Some("call `.to_host()` explicitly"),
                    );
                }

                let res_base = if matches!(
                    op.as_str(),
                    "==" | "!=" | "<" | "<=" | ">" | ">=" | "&&" | "||" | "in"
                ) {
                    "bool"
                } else {
                    lt.base.as_str()
                };
                SymType::plain(res_base).with_flags(Some(any_untrusted), Some(any_secret))
            }
            Expr::CallExpr {
                callee,
                args,
                kwargs,
                span,
            } => self.check_call(callee, args, kwargs, span, env),
        }
    }

    fn check_call(
        &mut self,
        callee: &Expr,
        args: &[Expr],
        kwargs: &[(String, Expr)],
        span: &Span,
        env: &HashMap<String, SymType>,
    ) -> SymType {
        for (_, v) in kwargs {
            self.check_expr(v, env);
        }

        if let Expr::Ident { name, .. } = callee {
            match name.as_str() {
                "trust" => {
                    self.err(
                        "SEC001",
                        "there is no general `trust()` cast".into(),
                        span,
                        Some("parse into a typed validator like `Hostname.parse(x)?`"),
                    );
                    return SymType::plain("unknown").with_flags(Some(true), None);
                }
                "exec_shell" => {
                    self.err(
                        "SEC003",
                        "`exec_shell` is forbidden".into(),
                        span,
                        Some("use `exec(\"/abs/path\", [...])`"),
                    );
                    return SymType::plain("Output");
                }
                "print" | "panic" => {
                    for a in args {
                        let at = self.check_expr(a, env);
                        if at.secret {
                            self.err(
                                "SEC010",
                                format!("cannot pass `secret` value to `{name}()`"),
                                a.span(),
                                None,
                            );
                        } else if at.untrusted
                            && !at.literal
                            && !is_log_scalar(&at.base)
                            && at.base != "LogSafeText"
                        {
                            self.err(
                                "SEC005",
                                format!("cannot pass untrusted `{}` directly to `{name}()`", at.desc()),
                                a.span(),
                                Some("sanitize with `LogSafeText.from(x)` first"),
                            );
                        }
                    }
                    return SymType::plain("unit");
                }
                "exec" => {
                    self.audit.push(AuditEntry {
                        kind: "exec",
                        function: self.current_fn.clone(),
                        span: span.clone(),
                        detail: String::new(),
                    });
                    if let Some(arg0) = args.first() {
                        let prog_t = self.check_expr(arg0, env);
                        if !prog_t.literal
                            || prog_t.base != "str"
                            || prog_t
                                .literal_str
                                .as_deref()
                                .is_some_and(|s| SHELL_BINARIES.contains(&s))
                        {
                            self.err(
                                "SEC003",
                                "`exec()` requires a non-shell string literal binary path".into(),
                                arg0.span(),
                                None,
                            );
                        }
                    } else {
                        self.err(
                            "SEC003",
                            "`exec()` requires a literal executable path".into(),
                            span,
                            None,
                        );
                    }
                    if let Some(argv) = args.get(1) {
                        match argv {
                            Expr::ListLit { elements, .. } => {
                                for elem in elements {
                                    let et = self.check_expr(elem, env);
                                    if et.secret {
                                        self.err(
                                            "SEC010",
                                            "cannot pass `secret` in `exec()` argv".into(),
                                            elem.span(),
                                            None,
                                        );
                                    } else if et.untrusted {
                                        self.err(
                                            "SEC004",
                                            format!("cannot pass `{}` as an `exec()` argument", et.desc()),
                                            elem.span(),
                                            Some("validate with `Hostname.parse(x)?` first"),
                                        );
                                    }
                                }
                            }
                            other => {
                                let lt = self.check_expr(other, env);
                                if lt.secret {
                                    self.err(
                                        "SEC010",
                                        "cannot pass `secret` in `exec()` argv".into(),
                                        other.span(),
                                        None,
                                    );
                                } else if lt.untrusted {
                                    self.err(
                                        "SEC004",
                                        "`exec()` argv must contain only literals or safe types".into(),
                                        other.span(),
                                        None,
                                    );
                                }
                            }
                        }
                    }
                    return SymType {
                        base: "Result".into(),
                        untrusted: true,
                        secret: false,
                        literal: false,
                        literal_str: None,
                        inner: vec![
                            SymType::plain("Output").with_flags(Some(true), None),
                            SymType::plain("Error"),
                        ],
                    };
                }
                "explicit_eq" => {
                    for a in args {
                        self.check_expr(a, env);
                    }
                    self.warn(
                        "SEC017",
                        "`explicit_eq()` is NOT constant-time guaranteed in v0.2-alpha".into(),
                        span,
                        Some("use a vetted external constant-time library for production crypto"),
                    );
                    return SymType::plain("bool");
                }
                _ => {
                    let arg_types: Vec<SymType> =
                        args.iter().map(|a| self.check_expr(a, env)).collect();
                    if let Some(fdecl) = self.functions.get(name.as_str()) {
                        return fdecl
                            .return_type
                            .as_ref()
                            .map(SymType::from_typeref)
                            .unwrap_or_else(|| SymType::plain("unit"));
                    }
                    return SymType::plain("unknown")
                        .with_flags(Some(arg_types.iter().any(|t| t.untrusted)), None);
                }
            }
        }

        if let Expr::FieldAccess { target, name: meth, .. } = callee {
            if let Expr::Ident { name: ns, .. } = target.as_ref() {
                if ns == "env" && meth == "secret" {
                    for a in args {
                        self.check_expr(a, env);
                    }
                    return SymType::plain("bytes").with_flags(None, Some(true));
                }
                if ns == "env" && meth == "get" {
                    for a in args {
                        self.check_expr(a, env);
                    }
                    return SymType::plain("str").with_flags(Some(true), None);
                }
                if self.packets.contains_key(ns.as_str()) && meth == "parse" {
                    let arg_t = args
                        .first()
                        .map(|a| self.check_expr(a, env))
                        .unwrap_or_else(|| SymType::plain("bytes").with_flags(Some(true), None));
                    return SymType {
                        base: "Result".into(),
                        untrusted: arg_t.untrusted,
                        secret: false,
                        literal: false,
                        literal_str: None,
                        inner: vec![
                            SymType::plain(ns).with_flags(Some(arg_t.untrusted), None),
                            SymType::plain("Error"),
                        ],
                    };
                }
                if ALLOWED_VALIDATORS.contains(&ns.as_str()) && matches!(meth.as_str(), "parse" | "from") {
                    for a in args {
                        let at = self.check_expr(a, env);
                        if at.secret {
                            self.err(
                                "SEC010",
                                format!("cannot pass `secret` to `{ns}.{meth}()`"),
                                a.span(),
                                Some("do not route secrets through host/log/path validators"),
                            );
                        }
                    }
                    return SymType {
                        base: "Result".into(),
                        untrusted: false,
                        secret: false,
                        literal: false,
                        literal_str: None,
                        inner: vec![SymType::plain(ns), SymType::plain("Error")],
                    };
                }
                if ns == "log" {
                    for a in args {
                        let at = self.check_expr(a, env);
                        if at.secret {
                            self.err(
                                "SEC010",
                                format!("cannot pass `secret` value to `log.{meth}()`"),
                                a.span(),
                                None,
                            );
                        } else if at.untrusted
                            && !at.literal
                            && !is_log_scalar(&at.base)
                            && at.base != "LogSafeText"
                        {
                            self.err(
                                "SEC005",
                                format!("cannot pass untrusted `{}` directly to `log.{meth}()`", at.desc()),
                                a.span(),
                                Some("sanitize with `LogSafeText.from(x)`"),
                            );
                        }
                    }
                    return SymType::plain("unit");
                }
                if ns == "csv" {
                    for a in args {
                        let at = self.check_expr(a, env);
                        if at.secret {
                            self.err(
                                "SEC010",
                                format!("cannot pass `secret` value to `csv.{meth}()`"),
                                a.span(),
                                None,
                            );
                        } else if at.untrusted
                            && !at.literal
                            && !is_log_scalar(&at.base)
                            && at.base != "CsvSafeCell"
                        {
                            self.err(
                                "SEC005",
                                format!("cannot pass untrusted `{}` directly to `csv.{meth}()`", at.desc()),
                                a.span(),
                                Some("sanitize with `CsvSafeCell.from(x)`"),
                            );
                        }
                    }
                    return SymType::plain("unit");
                }
                if ns == "fs" {
                    self.audit.push(AuditEntry {
                        kind: "fs",
                        function: self.current_fn.clone(),
                        span: span.clone(),
                        detail: meth.clone(),
                    });
                    if meth == "open" {
                        if let Some(dir) = args.first() {
                            self.check_expr(dir, env);
                        }
                        if let Some(path_arg) = args.get(1) {
                            let pt = self.check_expr(path_arg, env);
                            if pt.untrusted || pt.base != "ConfinedPath" {
                                self.err(
                                    "SEC007",
                                    format!("`fs.open()` requires `ConfinedPath`, got `{}`", pt.desc()),
                                    path_arg.span(),
                                    Some("parse with `ConfinedPath.parse(x)?`"),
                                );
                            }
                        }
                    } else {
                        for a in args {
                            self.check_expr(a, env);
                        }
                        if meth == "read_untrusted" {
                            return SymType::plain("bytes").with_flags(Some(true), None);
                        }
                    }
                    return SymType {
                        base: "Result".into(),
                        untrusted: true,
                        secret: false,
                        literal: false,
                        literal_str: None,
                        inner: vec![SymType::plain("File"), SymType::plain("Error")],
                    };
                }
                if ns == "net" {
                    self.audit.push(AuditEntry {
                        kind: "net",
                        function: self.current_fn.clone(),
                        span: span.clone(),
                        detail: meth.clone(),
                    });
                    for a in args {
                        self.check_expr(a, env);
                    }
                    return SymType::plain("bytes").with_flags(Some(true), None);
                }
                if ns == "ffi" {
                    self.audit.push(AuditEntry {
                        kind: "ffi",
                        function: self.current_fn.clone(),
                        span: span.clone(),
                        detail: meth.clone(),
                    });
                    if !self.in_unsafe {
                        self.err(
                            "SEC021",
                            format!("foreign call `ffi.{meth}` requires `unsafe {{ ... }}`"),
                            span,
                            None,
                        );
                    }
                    for a in args {
                        self.check_expr(a, env);
                    }
                    return SymType::plain("bytes").with_flags(Some(true), None);
                }
            }

            let recv_t = self.check_expr(target, env);
            let arg_types: Vec<SymType> = args.iter().map(|a| self.check_expr(a, env)).collect();
            if meth == "to_host" && is_endian_type(&recv_t.base) {
                let width = &recv_t.base[2..];
                return SymType::plain(&format!("u{width}"))
                    .with_flags(Some(recv_t.untrusted), Some(recv_t.secret));
            }
            if let Some(target_int) = meth
                .strip_prefix("try_into_")
                .filter(|t| t.starts_with('u') || t.starts_with('i'))
            {
                return SymType {
                    base: "Result".into(),
                    untrusted: recv_t.untrusted,
                    secret: recv_t.secret,
                    literal: false,
                    literal_str: None,
                    inner: vec![
                        SymType::plain(target_int)
                            .with_flags(Some(recv_t.untrusted), Some(recv_t.secret)),
                        SymType::plain("Error"),
                    ],
                };
            }
            if matches!(meth.as_str(), "clone" | "copy") && recv_t.secret {
                self.err(
                    "SEC016",
                    format!("cannot call `.{meth}()` on a `secret` value"),
                    span,
                    Some("avoid implicit duplicate copies of secrets"),
                );
            }
            return SymType::plain("unknown").with_flags(
                Some(recv_t.untrusted || arg_types.iter().any(|t| t.untrusted)),
                Some(recv_t.secret || arg_types.iter().any(|t| t.secret)),
            );
        }

        self.check_expr(callee, env);
        for a in args {
            self.check_expr(a, env);
        }
        SymType::plain("unknown")
    }
}

pub fn check_program(program: &Program, reveal_allowlist: Option<&[&str]>) -> IrProgram {
    Checker::new(program, reveal_allowlist).run()
}

#[cfg(test)]
mod tests {
    use crate::{check_source, check_source_with_allowlist};

    fn codes(src: &str) -> Vec<&'static str> {
        check_source(src, "tc.wimp")
            .diagnostics
            .iter()
            .map(|d| d.code)
            .collect()
    }

    #[test]
    fn typecheck_all_secret_and_taint_rules() {
        // SEC001: trust() forbidden and unknown verify validator
        assert!(codes("guard f(x: ?bytes) { let y = trust(x) }").contains(&"SEC001"));
        assert!(codes("guard f(x: ?bytes) { let y = x |> verify Nope }").contains(&"SEC001"));

        // SEC002: untrusted -> typed binding, sink http, sink sql, sink exec, sink log
        assert!(codes("guard f(x: ?bytes) { let h: Hostname = x }").contains(&"SEC002"));
        assert!(codes("guard f(x: ?bytes) { sink http x }").contains(&"SEC002"));
        assert!(codes("guard f(x: ?bytes) { sink sql x }").contains(&"SEC002"));
        assert!(codes("guard f(x: ?bytes) { sink exec \"/usr/bin/dig\" x }").contains(&"SEC002"));
        assert!(codes("guard f(x: ?bytes) { sink log x }").contains(&"SEC002"));
        assert!(check_source("guard f(x: ?bytes) { let u = x |> verify SafeUrl\n sink http u }", "tc.wimp").is_ok());
        assert!(check_source("guard f() { sink sql \"SELECT 1\" }", "tc.wimp").is_ok());
        assert!(check_source("guard f(x: ?u64) { let s: LogSafeText = x\n sink log s }", "tc.wimp").is_ok());

        // SEC003: exec_shell, non-literal exec, shell binary, missing exec arg
        assert!(codes("guard f() { exec_shell(\"id\") }").contains(&"SEC003"));
        assert!(codes("guard f(p: str) { exec(p, []) }").contains(&"SEC003"));
        assert!(codes("guard f() { exec(\"/bin/bash\", [\"-c\", \"id\"]) }").contains(&"SEC003"));
        assert!(codes("guard f() { exec() }").contains(&"SEC003"));
        assert!(codes("guard f(p: str) { sink exec p [] }").contains(&"SEC003"));

        // SEC004: untrusted non-list argv in exec()
        assert!(codes("guard f(x: ?bytes) { exec(\"/usr/bin/dig\", x) }").contains(&"SEC004"));

        // SEC005: untrusted -> print, panic, log.info, csv.write
        assert!(codes("guard f(x: ?bytes) { print(x) }").contains(&"SEC005"));
        assert!(codes("guard f(x: ?bytes) { panic(x) }").contains(&"SEC005"));
        assert!(codes("guard f(x: ?bytes) { log.info(x) }").contains(&"SEC005"));
        assert!(codes("guard f(x: ?bytes) { csv.write(x) }").contains(&"SEC005"));

        // SEC007: sink fs untrusted path
        assert!(codes("guard f(p: ?bytes) { sink fs p }").contains(&"SEC007"));
        assert!(check_source("guard f(p: ?bytes) { let c = p |> verify ConfinedPath\n sink fs c }", "tc.wimp").is_ok());

        // SEC008: endianness mismatch on let and binary ops + valid .to_host()
        assert!(codes("guard f(a: be16) { let x: u16 = a }").contains(&"SEC008"));
        assert!(codes("guard f(a: be16, b: le16) { let x = a + b }").contains(&"SEC008"));
        assert!(codes("guard f(a: be16, b: u16) { let x = a + b }").contains(&"SEC008"));
        assert!(check_source("guard f(a: be16, b: u16) { let x = a.to_host() + b }", "tc.wimp").is_ok());

        // SEC010: secret into every sink, print/panic/log/csv/verify/Validator.parse
        assert!(codes("guard f(k: !bytes) { sink exec \"/usr/bin/dig\" [k] }").contains(&"SEC010"));
        assert!(codes("guard f(k: !bytes) { sink exec \"/usr/bin/dig\" k }").contains(&"SEC010"));
        assert!(codes("guard f(k: !bytes) { sink print k }").contains(&"SEC010"));
        assert!(codes("guard f(k: !bytes) { sink csv k }").contains(&"SEC010"));
        assert!(codes("guard f(k: !bytes) { sink http k }").contains(&"SEC010"));
        assert!(codes("guard f(k: !bytes) { sink sql k }").contains(&"SEC010"));
        assert!(codes("guard f(k: !bytes) { sink fs k }").contains(&"SEC010"));
        assert!(codes("guard f(k: !bytes) { print(k) }").contains(&"SEC010"));
        assert!(codes("guard f(k: !bytes) { exec(\"/usr/bin/dig\", [k]) }").contains(&"SEC010"));
        assert!(codes("guard f(k: !bytes) { exec(\"/usr/bin/dig\", k) }").contains(&"SEC010"));
        assert!(codes("guard f(k: !bytes) { log.info(k) }").contains(&"SEC010"));
        assert!(codes("guard f(k: !bytes) { csv.write(k) }").contains(&"SEC010"));
        assert!(codes("guard f(k: !bytes) { let h = k |> verify Hostname }").contains(&"SEC010"));
        assert!(codes("guard f(k: !bytes) { let h = Hostname.parse(k) }").contains(&"SEC010"));

        // SEC012, SEC013, SEC015, SEC016 on secret ops
        assert!(codes("guard f(a: !u64, b: !u64) { let eq = a == b }").contains(&"SEC012"));
        assert!(codes("guard f(a: !bool, b: !bool) { let c = a && b }").contains(&"SEC013"));
        assert!(codes("guard f(k: !u8) { match k { 1 => { let x = 1 } _ => {} } }").contains(&"SEC013"));
        assert!(codes("guard f(a: !u64, b: u64) { let c = a / b }").contains(&"SEC015"));
        assert!(codes("guard f(a: u64, b: !u64) { let c = a << b }").contains(&"SEC015"));
        assert!(codes("guard f(k: !bytes) { let c = k.copy() }").contains(&"SEC016"));
    }

    #[test]
    fn typecheck_structs_namespaces_packets_and_reveal() {
        // SEC018: struct derive with unredacted secret vs @redact allowed for Debug/Display/Serialize
        assert!(codes("@derive(Debug)\nstruct Bad { key: !bytes }").contains(&"SEC018"));
        assert!(check_source("@derive(Debug)\nstruct Ok { @redact key: !bytes }", "tc.wimp").is_ok());
        assert!(codes("@derive(Clone)\nstruct BadClone { @redact key: !bytes }").contains(&"SEC018"));

        // SEC019 & SEC020: unseal empty reason, legacy reveal() rejected (SEC911), and allowlist
        assert!(codes("guard f(k: !bytes) { let r = reveal(k, reason: \"\") }").contains(&"SEC911"));
        assert!(codes("guard f(k: !bytes) { let r = unseal k because \"\" }").contains(&"SEC019"));
        let r_ok = check_source_with_allowlist(
            "guard f(k: !bytes) { let r = unseal k because \"debug\"\n sink log r }",
            "tc.wimp",
            Some(&["f"]),
        );
        assert!(r_ok.audit.iter().any(|a| a.kind == "reveal"));

        // SEC021: ffi requires unsafe block
        assert!(codes("guard f() { ffi.call() }").contains(&"SEC021"));
        let u_ok = check_source("guard f() { unsafe { ffi.call() } }", "tc.wimp");
        assert!(u_ok.is_ok() && u_ok.audit.iter().any(|a| a.kind == "unsafe"));

        // Namespaces: env, net, fs.read_untrusted, wire.parse, try_into, field access, duplicate struct/wire
        let ns_src = r#"
struct Box { val: u16 }
wire Frame [be, cap 64, mode = canonical_build] {
    len: u16
    if len == 0 {
        pad: u8
    }
}
guard caller(raw: ?bytes, b: Box) -> Result<u16, Error> {
    let s = env.secret("KEY")
    let e = env.get("HOST")
    let n = net.recv(1)
    let f = fs.read_untrusted(1)
    let p = Frame.parse(raw)?
    let x = p.len
    let y = b.val
    let z = x.try_into_u8()?
    let h = Hostname.parse(e)?
    sink exec "/usr/bin/dig" ["-q", h]
    sink log s
    sink log n
    sink log f
    return z
}
"#;
        let ns_codes: Vec<_> = check_source(ns_src, "ns.wimp")
            .diagnostics
            .iter()
            .map(|d| d.code)
            .collect();
        assert!(ns_codes.contains(&"SEC010")); // sink log s
        assert!(ns_codes.contains(&"SEC002")); // sink log n / f

        // Duplicate struct & packet -> SEC030; raw_preserving mode
        assert!(codes("struct A { x: u8 }\n struct A { x: u8 }").contains(&"SEC030"));
        assert!(codes("wire W [be, cap 4, mode = raw_preserving] { a: u8 }\n wire W [be, cap 4] { a: u8 }").contains(&"SEC030"));
        // Nested repeat inside if / unsafe
        assert!(codes("wire P [be] { x: u8\n if x == 1 { repeat { y: u8 } } }").contains(&"SEC024"));
        // Packet field access nested inside if and match
        let pkt_access = "wire P [be, cap 16] { tag: u8\n if tag == 1 { secret_v: !u8 } }\nguard g(p: P) { sink log p.secret_v }";
        assert!(codes(pkt_access).contains(&"SEC010"));
    }
}
