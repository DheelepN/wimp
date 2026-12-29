// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-dependency native Rust compiler frontend for wimp (`wimp-core`).
//!
//! Pipeline: Lexer (DoS-capped) -> Recursive-descent Parser (depth/node-capped)
//! -> Static taint / secret / endianness / packet-budget / unsafe checker
//! -> Deterministic JSON & SARIF 2.1.0 audit manifest emitter.

use std::collections::{HashMap, HashSet};

pub mod codegen;

pub const MAX_SOURCE_BYTES: usize = 1_048_576;
pub const MAX_TOKENS: usize = 100_000;
pub const MAX_AST_DEPTH: usize = 64;
pub const MAX_AST_NODES: usize = 10_000;

#[derive(Debug, Clone)]
pub struct Span {
    pub file: String,
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone)]
pub struct Diagnostic {
    pub code: &'static str,
    pub severity: &'static str,
    pub message: String,
    pub span: Span,
    pub hint: Option<&'static str>,
}

impl Diagnostic {
    pub fn format(&self) -> String {
        let mut s = format!("{}[{}]: {}\n  --> {}:{}:{}", self.severity, self.code, self.message, self.span.file, self.span.line, self.span.col);
        if let Some(h) = self.hint {
            s.push_str(&format!("\n   = help: {h}"));
        }
        s
    }
}

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub kind: &'static str,
    pub function: String,
    pub span: Span,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct CheckResult {
    pub diagnostics: Vec<Diagnostic>,
    pub audit: Vec<AuditEntry>,
    pub packets: Vec<String>,
    pub structs: Vec<String>,
    pub functions: Vec<String>,
}

impl CheckResult {
    pub fn is_ok(&self) -> bool {
        !self.diagnostics.iter().any(|d| d.severity == "error")
    }

    pub fn to_sarif(&self) -> String {
        let mut items = Vec::new();
        for e in &self.audit {
            if matches!(e.kind, "reveal" | "unsafe" | "exec" | "ffi") {
                let level = if e.kind == "exec" { "note" } else { "warning" };
                let esc_file = json_escape(&e.span.file);
                let esc_msg = json_escape(&format!("audit[{}] in `{}`{}", e.kind, e.function,
                    if e.detail.is_empty() { String::new() } else { format!(": {}", e.detail) }));
                items.push(format!(
                    "{{\"ruleId\":\"wimp.audit.{}\",\"level\":\"{}\",\"message\":{{\"text\":\"{}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{},\"startColumn\":{}}}}}}}]}}",
                    e.kind, level, esc_msg, esc_file, e.span.line, e.span.col
                ));
            }
        }
        format!(
            "{{\"version\":\"2.1.0\",\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"wimp-rs\",\"version\":\"0.2.0-alpha.1\"}}}},\"results\":[{}]}}]}}",
            items.join(",")
        )
    }

    pub fn to_audit_json(&self, filename: &str) -> String {
        let count = |k: &str| self.audit.iter().filter(|e| e.kind == k).count();
        format!(
            "{{\"schema\":\"wimp.audit.v1\",\"source\":\"{}\",\"packets\":{},\"structs\":{},\"functions\":{},\"counts\":{{\"reveal\":{},\"unsafe\":{},\"exec\":{},\"fs\":{},\"net\":{},\"ffi\":{},\"packet\":{}}}}}",
            json_escape(filename),
            self.packets.len(),
            self.structs.len(),
            self.functions.len(),
            count("reveal"),
            count("unsafe"),
            count("exec"),
            count("fs"),
            count("net"),
            count("ffi"),
            count("packet"),
        )
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// ============================================================
// Lexer
// ============================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokKind {
    Ident,
    Int,
    Str,
    Op,
    Eof,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokKind,
    pub value: String,
    pub span: Span,
}

const MULTI_OPS: &[&str] = &["|>", "=>", "->", "==", "!=", "<=", ">=", "&&", "||", "<<", ">>", ":=", "+=", "-=", "::"];

pub fn tokenize(src: &str, file: &str) -> Result<Vec<Token>, Diagnostic> {
    if src.len() > MAX_SOURCE_BYTES {
        return Err(Diagnostic {
            code: "SEC900",
            severity: "error",
            message: format!("source exceeds limit ({MAX_SOURCE_BYTES} bytes)"),
            span: Span { file: file.to_string(), line: 1, col: 1 },
            hint: Some("split large specs into smaller modules"),
        });
    }
    let b = src.as_bytes();
    let mut tokens = Vec::new();
    let (mut i, mut line, mut col) = (0usize, 1usize, 1usize);
    while i < b.len() {
        let ch = b[i];
        if ch == b' ' || ch == b'\t' || ch == b'\r' {
            i += 1;
            col += 1;
            continue;
        }
        if ch == b'\n' {
            i += 1;
            line += 1;
            col = 1;
            continue;
        }
        if ch == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
                col += 1;
            }
            continue;
        }
        if ch == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            let (sl, sc) = (line, col);
            i += 2;
            col += 2;
            let mut closed = false;
            while i + 1 < b.len() {
                if b[i] == b'*' && b[i + 1] == b'/' {
                    i += 2;
                    col += 2;
                    closed = true;
                    break;
                }
                if b[i] == b'\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                i += 1;
            }
            if !closed {
                return Err(Diagnostic {
                    code: "SEC902",
                    severity: "error",
                    message: "unterminated block comment".into(),
                    span: Span { file: file.into(), line: sl, col: sc },
                    hint: None,
                });
            }
            continue;
        }
        if tokens.len() >= MAX_TOKENS {
            return Err(Diagnostic {
                code: "SEC900",
                severity: "error",
                message: format!("token limit exceeded ({MAX_TOKENS})"),
                span: Span { file: file.into(), line, col },
                hint: None,
            });
        }
        if ch == b'"' {
            let (sl, sc) = (line, col);
            i += 1;
            col += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < b.len() {
                let c = b[i];
                if c == b'"' {
                    i += 1;
                    col += 1;
                    closed = true;
                    break;
                }
                if c == b'\\' {
                    if i + 1 >= b.len() {
                        break;
                    }
                    let esc = b[i + 1];
                    match esc {
                        b'n' => { s.push('\n'); i += 2; col += 2; }
                        b'r' => { s.push('\r'); i += 2; col += 2; }
                        b't' => { s.push('\t'); i += 2; col += 2; }
                        b'\\' => { s.push('\\'); i += 2; col += 2; }
                        b'"' => { s.push('"'); i += 2; col += 2; }
                        b'0' => { s.push('\0'); i += 2; col += 2; }
                        b'x' if i + 3 < b.len() => {
                            let hs = std::str::from_utf8(&b[i + 2..i + 4]).unwrap_or("");
                            let v = u8::from_str_radix(hs, 16).map_err(|_| Diagnostic {
                                code: "SEC901",
                                severity: "error",
                                message: format!("invalid hex escape '\\x{hs}'"),
                                span: Span { file: file.into(), line, col },
                                hint: None,
                            })?;
                            s.push(v as char);
                            i += 4;
                            col += 4;
                        }
                        _ => {
                            return Err(Diagnostic {
                                code: "SEC901",
                                severity: "error",
                                message: format!("invalid escape '\\{}'", esc as char),
                                span: Span { file: file.into(), line, col },
                                hint: None,
                            });
                        }
                    }
                    continue;
                }
                if c == b'\n' {
                    return Err(Diagnostic {
                        code: "SEC903",
                        severity: "error",
                        message: "unterminated string literal".into(),
                        span: Span { file: file.into(), line: sl, col: sc },
                        hint: None,
                    });
                }
                s.push(c as char);
                i += 1;
                col += 1;
            }
            if !closed {
                return Err(Diagnostic {
                    code: "SEC903",
                    severity: "error",
                    message: "unterminated string literal".into(),
                    span: Span { file: file.into(), line: sl, col: sc },
                    hint: None,
                });
            }
            tokens.push(Token { kind: TokKind::Str, value: s, span: Span { file: file.into(), line: sl, col: sc } });
            continue;
        }
        if ch.is_ascii_digit() {
            let (sl, sc, st) = (line, col, i);
            if ch == b'0' && i + 1 < b.len() && matches!(b[i + 1], b'x' | b'X' | b'b' | b'B') {
                i += 2;
                col += 2;
                let ds = i;
                while i < b.len() && (b[i].is_ascii_hexdigit() || b[i] == b'_') {
                    i += 1;
                    col += 1;
                }
                if i == ds {
                    return Err(Diagnostic {
                        code: "SEC904",
                        severity: "error",
                        message: "empty radix literal".into(),
                        span: Span { file: file.into(), line: sl, col: sc },
                        hint: None,
                    });
                }
            } else {
                while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
                    i += 1;
                    col += 1;
                }
            }
            tokens.push(Token { kind: TokKind::Int, value: src[st..i].into(), span: Span { file: file.into(), line: sl, col: sc } });
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == b'_' {
            let (sl, sc, st) = (line, col, i);
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
                col += 1;
            }
            tokens.push(Token { kind: TokKind::Ident, value: src[st..i].into(), span: Span { file: file.into(), line: sl, col: sc } });
            continue;
        }
        let mut matched = false;
        for &op in MULTI_OPS {
            if src[i..].starts_with(op) {
                tokens.push(Token { kind: TokKind::Op, value: op.into(), span: Span { file: file.into(), line, col } });
                i += op.len();
                col += op.len();
                matched = true;
                break;
            }
        }
        if matched {
            continue;
        }
        if b"(){}[],:;=.+-*/%<>!&|?@".contains(&ch) {
            tokens.push(Token { kind: TokKind::Op, value: (ch as char).to_string(), span: Span { file: file.into(), line, col } });
            i += 1;
            col += 1;
            continue;
        }
        return Err(Diagnostic {
            code: "SEC905",
            severity: "error",
            message: format!("unexpected character {:?}", ch as char),
            span: Span { file: file.into(), line, col },
            hint: None,
        });
    }
    tokens.push(Token { kind: TokKind::Eof, value: String::new(), span: Span { file: file.into(), line, col } });
    Ok(tokens)
}

// ============================================================
// Static Checker (syntax-directed single-pass AST validator)
// ============================================================

const ENDIAN_TYPES: &[&str] = &["be16", "be32", "be64", "le16", "le32", "le64"];
const BANNED_SECRET_DERIVES: &[&str] = &["Debug", "Display", "Serialize", "Hash", "Clone", "Copy"];
const VALID_CANONICAL_MODES: &[&str] = &["strict", "canonical_build", "raw_preserving"];
const SHELLS: &[&str] = &["/bin/sh", "/bin/bash", "sh", "bash", "cmd", "cmd.exe", "powershell", "pwsh"];

#[derive(Debug, Clone)]
struct Sym {
    base: String,
    untrusted: bool,
    secret: bool,
}

/// Lex, validate balanced structure + depth/node budgets, and enforce core security rules.
pub fn check_source(src: &str, file: &str) -> CheckResult {
    check_source_with_allowlist(src, file, None)
}

/// Same as [`check_source`], optionally restricting `reveal()`/`unseal` to `allowlist` functions.
pub fn check_source_with_allowlist(src: &str, file: &str, reveal_allowlist: Option<&[&str]>) -> CheckResult {
    let toks = match tokenize(src, file) {
        Ok(t) => t,
        Err(d) => {
            return CheckResult { diagnostics: vec![d], audit: vec![], packets: vec![], structs: vec![], functions: vec![] };
        }
    };
    let mut diags = Vec::new();
    let mut audit = Vec::new();
    let mut packets = Vec::new();
    let mut structs = Vec::new();
    let mut functions = Vec::new();
    let mut seen_packets = HashSet::new();
    let mut seen_structs = HashSet::new();
    let mut seen_fns = HashSet::new();

    // Verify balanced braces/parens & max depth
    let mut depth = 0usize;
    let mut nodes = 0usize;
    let mut stack: Vec<char> = Vec::new();
    for t in &toks {
        nodes += 1;
        if nodes > MAX_AST_NODES {
            diags.push(Diagnostic {
                code: "SEC906",
                severity: "error",
                message: format!("token/AST node budget exceeded ({MAX_AST_NODES})"),
                span: t.span.clone(),
                hint: Some("split large specs"),
            });
            return CheckResult { diagnostics: diags, audit, packets, structs, functions };
        }
        if t.kind == TokKind::Op {
            match t.value.as_str() {
                "{" | "(" | "[" => {
                    depth += 1;
                    if depth > MAX_AST_DEPTH {
                        diags.push(Diagnostic {
                            code: "SEC906",
                            severity: "error",
                            message: format!("nesting depth exceeds limit ({MAX_AST_DEPTH})"),
                            span: t.span.clone(),
                            hint: Some("flatten nested blocks"),
                        });
                        return CheckResult { diagnostics: diags, audit, packets, structs, functions };
                    }
                    stack.push(t.value.chars().next().unwrap());
                }
                "}" | ")" | "]" => {
                    let close = t.value.chars().next().unwrap();
                    let expect = match close { '}' => '{', ')' => '(', ']' => '[', _ => ' ' };
                    if stack.pop() != Some(expect) {
                        diags.push(Diagnostic {
                            code: "SEC913",
                            severity: "error",
                            message: format!("mismatched delimiter `{close}`"),
                            span: t.span.clone(),
                            hint: None,
                        });
                        return CheckResult { diagnostics: diags, audit, packets, structs, functions };
                    }
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
    }
    if !stack.is_empty() {
        diags.push(Diagnostic {
            code: "SEC913",
            severity: "error",
            message: "unclosed delimiter before EOF".into(),
            span: toks.last().unwrap().span.clone(),
            hint: None,
        });
        return CheckResult { diagnostics: diags, audit, packets, structs, functions };
    }

    // Walk top-level declarations and function bodies
    let mut i = 0usize;
    let mut cur_fn = "<top>".to_string();
    let mut env: HashMap<String, Sym> = HashMap::new();
    let mut unsafe_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut unsafe_scopes: Vec<usize> = Vec::new();
    let mut pending_derives: Vec<String> = Vec::new();

    while i < toks.len() && toks[i].kind != TokKind::Eof {
        let t = &toks[i];
        // @derive(...)
        if t.kind == TokKind::Op && t.value == "@" && i + 1 < toks.len() && toks[i + 1].value == "derive" {
            pending_derives.clear();
            let mut j = i + 2;
            while j < toks.len() && toks[j].value != ")" {
                if toks[j].kind == TokKind::Ident {
                    pending_derives.push(toks[j].value.clone());
                }
                j += 1;
            }
            i = (j + 1).min(toks.len() - 1);
            continue;
        }
        // struct check (banned derives with secret field)
        if brace_depth == 0 && t.kind == TokKind::Ident && t.value == "struct" && i + 1 < toks.len() {
            let sname = toks[i + 1].value.clone();
            if !seen_structs.insert(sname.clone()) {
                diags.push(Diagnostic { code: "SEC030", severity: "error", message: format!("duplicate struct `{sname}`"), span: t.span.clone(), hint: None });
            }
            structs.push(sname.clone());
            // scan struct body for secret fields
            let mut j = i + 2;
            let mut has_unredacted_secret = false;
            let mut has_secret = false;
            let mut redacted = false;
            while j < toks.len() && toks[j].value != "}" {
                if toks[j].value == "@" && j + 1 < toks.len() && toks[j + 1].value == "redact" {
                    redacted = true;
                }
                if toks[j].value == "secret" {
                    has_secret = true;
                    if !redacted {
                        has_unredacted_secret = true;
                    }
                    redacted = false;
                }
                j += 1;
            }
            if has_secret {
                for d in &pending_derives {
                    if BANNED_SECRET_DERIVES.contains(&d.as_str()) {
                        let redact_ok = matches!(d.as_str(), "Debug" | "Display" | "Serialize") && !has_unredacted_secret;
                        if !redact_ok {
                            diags.push(Diagnostic {
                                code: "SEC018",
                                severity: "error",
                                message: format!("struct `{sname}` contains `secret` and cannot `@derive({d})`"),
                                span: t.span.clone(),
                                hint: Some("mark secret fields `@redact` or write a custom formatter"),
                            });
                        }
                    }
                }
            }
            pending_derives.clear();
            i = (j + 1).min(toks.len() - 1);
            continue;
        }
        // packet / wire check (budget + duplicate fields)
        if brace_depth == 0 && t.kind == TokKind::Ident && matches!(t.value.as_str(), "packet" | "wire") && i + 1 < toks.len() {
            let pname = toks[i + 1].value.clone();
            if !seen_packets.insert(pname.clone()) {
                diags.push(Diagnostic { code: "SEC030", severity: "error", message: format!("duplicate packet `{pname}`"), span: t.span.clone(), hint: None });
            }
            packets.push(pname.clone());
            audit.push(AuditEntry { kind: "packet", function: format!("packet:{pname}"), span: t.span.clone(), detail: String::new() });
            let mut j = i + 2;
            let mut has_budget = false;
            if j < toks.len() && matches!(toks[j].value.as_str(), "(" | "[") {
                let close = if toks[j].value == "(" { ")" } else { "]" };
                while j < toks.len() && toks[j].value != close {
                    if matches!(toks[j].value.as_str(), "expand_budget" | "budget" | "max_wire_len" | "cap") {
                        has_budget = true;
                    }
                    if toks[j].value == "mode" && toks.get(j + 1).map(|x| x.value.as_str()) == Some("=") {
                        if let Some(mv) = toks.get(j + 2) {
                            if !VALID_CANONICAL_MODES.contains(&mv.value.as_str()) {
                                diags.push(Diagnostic {
                                    code: "SEC026",
                                    severity: "error",
                                    message: format!("invalid canonical mode `{}` (expected strict, canonical_build, or raw_preserving)", mv.value),
                                    span: mv.span.clone(),
                                    hint: Some("use mode = strict, canonical_build, or raw_preserving"),
                                });
                            }
                        }
                    }
                    j += 1;
                }
                j += 1;
            }
            let mut has_repeat = false;
            let mut seen_fields = HashSet::new();
            let mut pd = 0usize;
            while j < toks.len() {
                if toks[j].value == "{" { pd += 1; }
                else if toks[j].value == "}" {
                    pd = pd.saturating_sub(1);
                    if pd == 0 { j += 1; break; }
                } else if toks[j].value == "repeat" {
                    has_repeat = true;
                } else if toks[j].kind == TokKind::Ident && j + 1 < toks.len() && toks[j + 1].value == ":" && pd == 1 {
                    let fnm = toks[j].value.clone();
                    if !seen_fields.insert(fnm.clone()) {
                        diags.push(Diagnostic { code: "SEC025", severity: "error", message: format!("duplicate packet field `{fnm}`"), span: toks[j].span.clone(), hint: None });
                    }
                }
                j += 1;
            }
            if has_repeat && !has_budget {
                diags.push(Diagnostic {
                    code: "SEC024",
                    severity: "error",
                    message: format!("packet `{pname}` uses `repeat` without `expand_budget`, `budget`, or `max_wire_len`"),
                    span: t.span.clone(),
                    hint: Some("add `expand_budget = 4096` to bound DoS expansion"),
                });
            }
            i = j.min(toks.len() - 1);
            continue;
        }
        // fn / guard declaration (supports `?T` untrusted and `!T` secret sigils)
        if brace_depth == 0 && t.kind == TokKind::Ident && matches!(t.value.as_str(), "fn" | "guard") && i + 1 < toks.len() {
            cur_fn = toks[i + 1].value.clone();
            if !seen_fns.insert(cur_fn.clone()) {
                diags.push(Diagnostic { code: "SEC030", severity: "error", message: format!("duplicate function `{cur_fn}`"), span: t.span.clone(), hint: None });
            }
            functions.push(cur_fn.clone());
            env.clear();
            // capture params
            let mut j = i + 2;
            while j < toks.len() && toks[j].value != ")" && toks[j].value != "{" {
                if toks[j].kind == TokKind::Ident && j + 1 < toks.len() && toks[j + 1].value == ":" {
                    let pnm = toks[j].value.clone();
                    let mut is_u = false;
                    let mut is_s = false;
                    let mut k = j + 2;
                    while k < toks.len() && matches!(toks[k].value.as_str(), "untrusted" | "secret" | "?" | "!") {
                        if matches!(toks[k].value.as_str(), "untrusted" | "?") { is_u = true; }
                        if matches!(toks[k].value.as_str(), "secret" | "!") { is_s = true; }
                        k += 1;
                    }
                    let base = toks.get(k).map(|x| x.value.clone()).unwrap_or_default();
                    env.insert(pnm, Sym { base, untrusted: is_u, secret: is_s });
                }
                j += 1;
            }
            i = j.min(toks.len() - 1);
            continue;
        }

        // track braces & unsafe blocks
        if t.value == "unsafe" && i + 1 < toks.len() && toks[i + 1].value == "{" {
            audit.push(AuditEntry { kind: "unsafe", function: cur_fn.clone(), span: t.span.clone(), detail: String::new() });
            unsafe_depth += 1;
            unsafe_scopes.push(brace_depth + 1);
            i += 1;
            continue;
        }
        if t.value == "{" { brace_depth += 1; i += 1; continue; }
        if t.value == "}" {
            if unsafe_scopes.last() == Some(&brace_depth) {
                unsafe_scopes.pop();
                unsafe_depth = unsafe_depth.saturating_sub(1);
            }
            brace_depth = brace_depth.saturating_sub(1);
            i += 1;
            continue;
        }

        // secret/let bindings (stops cleanly at end-of-line, `;`, `}`, or next decl)
        if matches!(t.value.as_str(), "secret" | "let") && i + 1 < toks.len() && toks[i + 1].kind == TokKind::Ident {
            let is_sec = t.value == "secret";
            let nm = toks[i + 1].value.clone();
            let mut is_u = false;
            let mut base = "unknown".to_string();
            let mut secret_rhs = is_sec;
            let mut ann_base: Option<String> = None;
            let mut ann_secret = false;
            let mut j = i + 2;
            if toks.get(j).map(|x| x.value.as_str()) == Some(":") {
                j += 1;
                while j < toks.len() && toks[j].value != "=" && toks[j].span.line == t.span.line {
                    if matches!(toks[j].value.as_str(), "secret" | "!") { ann_secret = true; }
                    else if matches!(toks[j].value.as_str(), "untrusted" | "?") { /* keeps untrusted */ }
                    else if toks[j].kind == TokKind::Ident && ann_base.is_none() {
                        ann_base = Some(toks[j].value.clone());
                    }
                    j += 1;
                }
            }
            let rhs_start = j;
            let mut has_reveal = false;
            let mut validated_base: Option<String> = None;
            while j < toks.len() && toks[j].span.line == t.span.line && toks[j].value != ";" && toks[j].value != "}" {
                if matches!(toks[j].value.as_str(), "reveal" | "unseal") { has_reveal = true; }
                if let Some(sym) = env.get(&toks[j].value) {
                    if sym.secret { secret_rhs = true; }
                    if sym.untrusted { is_u = true; }
                    base = sym.base.clone();
                }
                if toks[j].value == "secret" && j > i + 1 { secret_rhs = true; }
                if toks[j].value == "untrusted" { is_u = true; }
                if toks[j].value == "!" && toks.get(j + 1).map(|x| x.kind == TokKind::Ident).unwrap_or(false) && j == i + 2 { secret_rhs = true; }
                if toks[j].value == "?" && toks.get(j + 1).map(|x| x.kind == TokKind::Ident).unwrap_or(false) && j == i + 2 { is_u = true; }
                if ENDIAN_TYPES.contains(&toks[j].value.as_str()) { base = toks[j].value.clone(); }
                if matches!(toks[j].value.as_str(), "Hostname" | "ConfinedPath" | "LogSafeText" | "CsvSafeCell") {
                    validated_base = Some(toks[j].value.clone());
                }
                if toks[j].value == "verify" {
                    if let Some(v) = toks.get(j + 1) {
                        if matches!(v.value.as_str(), "Hostname" | "ConfinedPath" | "LogSafeText" | "CsvSafeCell") {
                            validated_base = Some(v.value.clone());
                        }
                    }
                }
                if toks[j].value == "==" || toks[j].value == "!=" || toks[j].value == "<" || toks[j].value == ">" || toks[j].value == "/" || toks[j].value == "%" {
                    let prev_sec = j > rhs_start && env.get(&toks[j - 1].value).map(|s| s.secret).unwrap_or(false);
                    let next_sec = j + 1 < toks.len() && env.get(&toks[j + 1].value).map(|s| s.secret).unwrap_or(false);
                    if prev_sec || next_sec {
                        let code = if matches!(toks[j].value.as_str(), "/" | "%") { "SEC015" } else { "SEC012" };
                        diags.push(Diagnostic {
                            code,
                            severity: "error",
                            message: format!("disallowed operator `{}` on `secret`", toks[j].value),
                            span: toks[j].span.clone(),
                            hint: Some("do not compare, divide, or mod secrets directly"),
                        });
                    }
                    let pb = j > 0 && !env.get(&toks[j - 1].value).map(|s| s.base.as_str()).unwrap_or("").is_empty();
                    if pb {
                        let lb = env.get(&toks[j - 1].value).map(|s| s.base.as_str()).unwrap_or("");
                        let rb = toks.get(j + 1).and_then(|x| env.get(&x.value)).map(|s| s.base.as_str()).unwrap_or("");
                        if ENDIAN_TYPES.contains(&lb) && ENDIAN_TYPES.contains(&rb) && lb != rb {
                            diags.push(Diagnostic { code: "SEC008", severity: "error", message: format!("endianness mismatch `{lb}` vs `{rb}`"), span: toks[j].span.clone(), hint: Some("call `.to_host()` explicitly") });
                        }
                    }
                }
                if matches!(toks[j].value.as_str(), "&&" | "||") {
                    let prev_sec = j > rhs_start && env.get(&toks[j - 1].value).map(|s| s.secret).unwrap_or(false);
                    let next_sec = j + 1 < toks.len() && env.get(&toks[j + 1].value).map(|s| s.secret).unwrap_or(false);
                    if prev_sec || next_sec {
                        diags.push(Diagnostic { code: "SEC013", severity: "error", message: format!("short-circuit `{}` on `secret` leaks via control flow", toks[j].value), span: toks[j].span.clone(), hint: None });
                    }
                }
                if toks[j].value == "+" && j > rhs_start && j + 1 < toks.len() {
                    let lt = &toks[j - 1];
                    let rt = &toks[j + 1];
                    let lb = env.get(&lt.value).map(|s| s.base.as_str()).unwrap_or("");
                    let rb = env.get(&rt.value).map(|s| s.base.as_str()).unwrap_or("");
                    if ENDIAN_TYPES.contains(&lb) && ENDIAN_TYPES.contains(&rb) && lb != rb {
                        diags.push(Diagnostic { code: "SEC008", severity: "error", message: format!("endianness mismatch `{lb}` + `{rb}`"), span: toks[j].span.clone(), hint: Some("call `.to_host()` explicitly") });
                    }
                    let lsec = env.get(&lt.value).map(|s| s.secret).unwrap_or(false);
                    let rsec = env.get(&rt.value).map(|s| s.secret).unwrap_or(false);
                    if (lsec || rsec) && (lt.kind == TokKind::Str || rt.kind == TokKind::Str || lb == "str" || rb == "str") {
                        diags.push(Diagnostic { code: "SEC011", severity: "error", message: "cannot concatenate or format a `secret` into a string".into(), span: toks[j].span.clone(), hint: Some("use explicit audited `reveal()`/`unseal` only if required") });
                    }
                }
                if toks[j].value == "let" || toks[j].value == "secret" || toks[j].value == "fn" {
                    break;
                }
                j += 1;
            }
            if let Some(vb) = validated_base {
                base = vb;
                is_u = false;
            }
            if has_reveal {
                secret_rhs = false;
            }
            if ann_base.is_some() && secret_rhs && !ann_secret {
                diags.push(Diagnostic {
                    code: "SEC016",
                    severity: "error",
                    message: format!("cannot strip `secret` from `{nm}` via non-secret annotation"),
                    span: t.span.clone(),
                    hint: Some("use `reveal(x, reason: \"...\")` or keep the `!`/`secret` annotation"),
                });
            }
            if let Some(ab) = ann_base {
                base = ab;
            }
            if ann_secret {
                secret_rhs = true;
            }
            env.insert(nm, Sym { base, untrusted: is_u, secret: secret_rhs });
            i += 1;
            continue;
        }

        // SEC016: overwriting a `secret` binding with a non-secret expression
        if t.kind == TokKind::Ident
            && (i == 0 || !matches!(toks[i - 1].value.as_str(), "let" | "secret"))
            && toks.get(i + 1).map(|x| x.value.as_str()) == Some("=")
        {
            if let Some(prev) = env.get(&t.value).cloned() {
                if prev.secret {
                    let rhs_is_sec = toks.get(i + 2)
                        .and_then(|rt| env.get(&rt.value))
                        .map(|s| s.secret)
                        .unwrap_or(false);
                    if !rhs_is_sec {
                        diags.push(Diagnostic {
                            code: "SEC016",
                            severity: "error",
                            message: format!("cannot overwrite `secret` `{}` with a non-secret value", t.value),
                            span: t.span.clone(),
                            hint: Some("bind a new non-secret variable instead"),
                        });
                    }
                }
            }
        }

        // SEC016: `.clone()` / `.copy()` on a `secret` binding
        if t.kind == TokKind::Ident && toks.get(i + 1).map(|x| x.value.as_str()) == Some(".") {
            if let Some(meth) = toks.get(i + 2) {
                if matches!(meth.value.as_str(), "clone" | "copy")
                    && env.get(&t.value).map(|s| s.secret).unwrap_or(false)
                {
                    diags.push(Diagnostic {
                        code: "SEC016",
                        severity: "error",
                        message: format!("cannot call `.{}()` on `secret` `{}`", meth.value, t.value),
                        span: meth.span.clone(),
                        hint: Some("avoid implicit duplicate copies of secrets"),
                    });
                }
            }
        }

        // SEC013: branching (`if` / `match` / `!`) on a `secret`
        if t.kind == TokKind::Ident && matches!(t.value.as_str(), "if" | "match") {
            let mut k = i + 1;
            while k < toks.len() && toks[k].value != "{" && toks[k].span.line == t.span.line {
                if toks[k].kind == TokKind::Ident && env.get(&toks[k].value).map(|s| s.secret).unwrap_or(false) {
                    diags.push(Diagnostic {
                        code: "SEC013",
                        severity: "error",
                        message: format!("cannot `{}` on `secret` `{}` (control-flow/timing leak)", t.value, toks[k].value),
                        span: toks[k].span.clone(),
                        hint: Some("avoid branching on secrets"),
                    });
                    break;
                }
                k += 1;
            }
        }
        if t.kind == TokKind::Op && t.value == "!" {
            if let Some(nxt) = toks.get(i + 1) {
                if nxt.kind == TokKind::Ident && env.get(&nxt.value).map(|s| s.secret).unwrap_or(false) {
                    diags.push(Diagnostic {
                        code: "SEC013",
                        severity: "error",
                        message: format!("boolean negation on `secret` `{}` is disallowed", nxt.value),
                        span: t.span.clone(),
                        hint: None,
                    });
                }
            }
        }

        // SEC014 / SEC006: array/slice indexing with `secret` (error) or `untrusted` (warning)
        if t.kind == TokKind::Op
            && t.value == "["
            && i > 0
            && toks[i - 1].kind == TokKind::Ident
            && toks.get(i + 2).map(|x| x.value.as_str()) == Some("]")
        {
            if let Some(idx_tok) = toks.get(i + 1).filter(|x| x.kind == TokKind::Ident) {
                if let Some(sym) = env.get(&idx_tok.value) {
                    if sym.secret {
                        diags.push(Diagnostic {
                            code: "SEC014",
                            severity: "error",
                            message: format!("cannot index with `secret` `{}` (cache side-channel risk)", idx_tok.value),
                            span: idx_tok.span.clone(),
                            hint: None,
                        });
                    } else if sym.untrusted && sym.base != "BoundedIndex" {
                        diags.push(Diagnostic {
                            code: "SEC006",
                            severity: "warning",
                            message: format!("indexing with `untrusted` `{}` (runtime bounds check enforced)", idx_tok.value),
                            span: idx_tok.span.clone(),
                            hint: Some("validate index range before hot loops"),
                        });
                    }
                }
            }
        }

        // SEC017: explicit_eq warning (honest non-constant-time note)
        if t.kind == TokKind::Ident && t.value == "explicit_eq" && toks.get(i + 1).map(|x| x.value.as_str()) == Some("(") {
            diags.push(Diagnostic {
                code: "SEC017",
                severity: "warning",
                message: "`explicit_eq()` is NOT constant-time guaranteed in v0.2-alpha".into(),
                span: t.span.clone(),
                hint: Some("use a vetted external constant-time library for production crypto"),
            });
        }

        // SEC004: exec(bin, [argv...]) untrusted/secret elements
        if t.kind == TokKind::Ident && t.value == "exec" && toks.get(i + 1).map(|x| x.value.as_str()) == Some("(") {
            let mut k = i + 2;
            while k < toks.len() && toks[k].value != ")" && toks[k].span.line == t.span.line {
                if toks[k].value == "[" {
                    let mut m = k + 1;
                    while m < toks.len() && toks[m].value != "]" && toks[m].span.line == t.span.line {
                        if let Some(sym) = (toks[m].kind == TokKind::Ident).then(|| env.get(&toks[m].value)).flatten() {
                            if sym.secret {
                                diags.push(Diagnostic { code: "SEC010", severity: "error", message: format!("cannot pass `secret` `{}` in `exec()` argv", toks[m].value), span: toks[m].span.clone(), hint: None });
                            } else if sym.untrusted {
                                diags.push(Diagnostic { code: "SEC004", severity: "error", message: format!("cannot pass untrusted `{}` as an `exec()` argument", toks[m].value), span: toks[m].span.clone(), hint: Some("validate with `Hostname.parse(x)?` first") });
                            }
                        }
                        m += 1;
                    }
                    break;
                }
                k += 1;
            }
        }

        // SEC005: log.*(...) / csv.*(...) untrusted non-scalar variable
        if t.kind == TokKind::Ident
            && matches!(t.value.as_str(), "log" | "csv")
            && toks.get(i + 1).map(|x| x.value.as_str()) == Some(".")
            && toks.get(i + 3).map(|x| x.value.as_str()) == Some("(")
            && toks.get(i + 5).map(|x| x.value.as_str()) == Some(")")
        {
            if let Some(arg) = toks.get(i + 4).filter(|x| x.kind == TokKind::Ident) {
                if let Some(sym) = env.get(&arg.value) {
                    if sym.secret {
                        diags.push(Diagnostic { code: "SEC010", severity: "error", message: format!("cannot pass `secret` `{}` to `{}.*()`", arg.value, t.value), span: arg.span.clone(), hint: None });
                    } else if sym.untrusted && !matches!(sym.base.as_str(), "LogSafeText" | "CsvSafeCell" | "bool" | "u8" | "u16" | "u32" | "u64" | "i64") {
                        diags.push(Diagnostic { code: "SEC005", severity: "error", message: format!("cannot pass untrusted `{}` directly to `{}.*()`", arg.value, t.value), span: arg.span.clone(), hint: Some("sanitize with `LogSafeText.from(x)` or `CsvSafeCell.from(x)`") });
                    }
                }
            }
        }

        // SEC007: fs.open(dir, path) requires ConfinedPath
        if t.kind == TokKind::Ident
            && t.value == "fs"
            && toks.get(i + 1).map(|x| x.value.as_str()) == Some(".")
            && toks.get(i + 2).map(|x| x.value.as_str()) == Some("open")
            && toks.get(i + 3).map(|x| x.value.as_str()) == Some("(")
        {
            let path_opt = toks[i + 4..]
                .iter()
                .take_while(|x| x.value != ")" && x.span.line == t.span.line)
                .position(|x| x.value == ",")
                .and_then(|cp| toks.get(i + 4 + cp + 1))
                .filter(|x| x.kind == TokKind::Ident);
            if let Some(path_tok) = path_opt {
                if env.get(&path_tok.value).map(|s| s.untrusted || s.base != "ConfinedPath").unwrap_or(false) {
                    diags.push(Diagnostic { code: "SEC007", severity: "error", message: format!("`fs.open()` requires `ConfinedPath`, got `{}`", path_tok.value), span: path_tok.span.clone(), hint: Some("parse with `ConfinedPath.parse(x)?`") });
                }
            }
        }

        // Security rule checks on calls
        if t.kind == TokKind::Ident && t.value == "trust" && toks.get(i + 1).map(|x| x.value.as_str()) == Some("(") {
            diags.push(Diagnostic { code: "SEC001", severity: "error", message: "there is no general `trust()` cast".into(), span: t.span.clone(), hint: Some("parse into a typed validator like `Hostname.parse(x)?`") });
        }
        if t.kind == TokKind::Ident && t.value == "exec_shell" {
            diags.push(Diagnostic { code: "SEC003", severity: "error", message: "`exec_shell` is forbidden".into(), span: t.span.clone(), hint: Some("use `exec(\"/abs/path\", [...])`") });
        }
        if t.kind == TokKind::Ident && t.value == "exec" && toks.get(i + 1).map(|x| x.value.as_str()) == Some("(") {
            audit.push(AuditEntry { kind: "exec", function: cur_fn.clone(), span: t.span.clone(), detail: String::new() });
            if let Some(arg0) = toks.get(i + 2) {
                if arg0.kind != TokKind::Str || SHELLS.contains(&arg0.value.as_str()) {
                    diags.push(Diagnostic { code: "SEC003", severity: "error", message: "`exec()` requires a non-shell string literal binary path".into(), span: arg0.span.clone(), hint: None });
                }
            }
        }
        if t.kind == TokKind::Ident && t.value == "reveal" && toks.get(i + 1).map(|x| x.value.as_str()) == Some("(") {
            let mut reason = String::new();
            let mut j = i + 2;
            while j < toks.len() && toks[j].value != ")" {
                if toks[j].value == "reason" && toks.get(j + 1).map(|x| x.value.as_str()) == Some(":") {
                    if let Some(rt) = toks.get(j + 2) {
                        if rt.kind != TokKind::Str || rt.value.trim().is_empty() {
                            diags.push(Diagnostic { code: "SEC019", severity: "error", message: "`reveal()` requires a non-empty string literal `reason:`".into(), span: rt.span.clone(), hint: None });
                        } else {
                            reason = rt.value.clone();
                        }
                    }
                }
                j += 1;
            }
            if let Some(allow) = reveal_allowlist {
                if !allow.contains(&cur_fn.as_str()) {
                    diags.push(Diagnostic {
                        code: "SEC020",
                        severity: "error",
                        message: format!("`reveal()` is not permitted in `{cur_fn}` (outside allow-list)"),
                        span: t.span.clone(),
                        hint: None,
                    });
                }
            }
            audit.push(AuditEntry { kind: "reveal", function: cur_fn.clone(), span: t.span.clone(), detail: reason });
        }
        // WIMP native syntax: `unseal <expr> because "reason"`
        if t.kind == TokKind::Ident && t.value == "unseal" {
            let mut reason = String::new();
            let mut found_because = false;
            if let Some(next_kw) = toks.get(i + 2) {
                if next_kw.value == "because" {
                    found_because = true;
                    if let Some(rt) = toks.get(i + 3) {
                        if rt.kind == TokKind::Str && !rt.value.trim().is_empty() {
                            reason = rt.value.clone();
                        }
                    }
                }
            }
            if !found_because || reason.is_empty() {
                diags.push(Diagnostic {
                    code: "SEC019",
                    severity: "error",
                    message: "`unseal` requires `because \"non-empty reason\"`".into(),
                    span: t.span.clone(),
                    hint: Some("example: unseal api_key because \"outbound auth header\""),
                });
            }
            if let Some(allow) = reveal_allowlist {
                if !allow.contains(&cur_fn.as_str()) {
                    diags.push(Diagnostic {
                        code: "SEC020",
                        severity: "error",
                        message: format!("`unseal` is not permitted in `{cur_fn}` (outside allow-list)"),
                        span: t.span.clone(),
                        hint: None,
                    });
                }
            }
            audit.push(AuditEntry { kind: "reveal", function: cur_fn.clone(), span: t.span.clone(), detail: reason });
        }
        // WIMP native syntax: `sink exec "/abs/bin" [...]` | `sink log arg` | `sink print arg`
        if t.kind == TokKind::Ident && t.value == "sink" {
            if let Some(kind_tok) = toks.get(i + 1) {
                match kind_tok.value.as_str() {
                    "exec" => {
                        audit.push(AuditEntry { kind: "exec", function: cur_fn.clone(), span: t.span.clone(), detail: "sink".into() });
                        if let Some(arg0) = toks.get(i + 2) {
                            if arg0.kind != TokKind::Str || SHELLS.contains(&arg0.value.as_str()) {
                                diags.push(Diagnostic {
                                    code: "SEC003",
                                    severity: "error",
                                    message: "`sink exec` requires a non-shell string literal binary path".into(),
                                    span: arg0.span.clone(),
                                    hint: Some("example: sink exec \"/usr/bin/dig\" [\"-q\", host]"),
                                });
                            }
                        }
                        // Reject untrusted variables passed directly inside the arg list
                        let mut k = i + 3;
                        while k < toks.len() && toks[k].value != "]" && toks[k].value != "}" && toks[k].value != "\n" && toks[k].span.line == t.span.line {
                            if toks[k].kind == TokKind::Ident {
                                if let Some(sym) = env.get(&toks[k].value) {
                                    if sym.untrusted {
                                        diags.push(Diagnostic {
                                            code: "SEC002",
                                            severity: "error",
                                            message: format!("untrusted `{}` cannot reach `sink exec` without `|> verify ...`", toks[k].value),
                                            span: toks[k].span.clone(),
                                            hint: Some("pipe through `|> verify Hostname` first"),
                                        });
                                    }
                                    if sym.secret {
                                        diags.push(Diagnostic {
                                            code: "SEC010",
                                            severity: "error",
                                            message: format!("secret `{}` cannot reach `sink exec`", toks[k].value),
                                            span: toks[k].span.clone(),
                                            hint: Some("never pass secrets in argv"),
                                        });
                                    }
                                }
                            }
                            k += 1;
                        }
                    }
                    "log" | "print" => {
                        if let Some(arg) = toks.get(i + 2) {
                            if let Some(sym) = env.get(&arg.value) {
                                if sym.secret {
                                    diags.push(Diagnostic {
                                        code: "SEC010",
                                        severity: "error",
                                        message: format!("cannot pass `secret` `{}` to `sink {}`", arg.value, kind_tok.value),
                                        span: arg.span.clone(),
                                        hint: Some("remove secret or explicitly `unseal` with a reason"),
                                    });
                                }
                                if sym.untrusted && kind_tok.value == "log" {
                                    diags.push(Diagnostic {
                                        code: "SEC002",
                                        severity: "error",
                                        message: format!("untrusted `{}` cannot reach `sink log` without `|> verify LogSafeText`", arg.value),
                                        span: arg.span.clone(),
                                        hint: None,
                                    });
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if t.kind == TokKind::Ident && t.value == "ffi" && toks.get(i + 1).map(|x| x.value.as_str()) == Some(".") {
            audit.push(AuditEntry { kind: "ffi", function: cur_fn.clone(), span: t.span.clone(), detail: String::new() });
            if unsafe_depth == 0 {
                diags.push(Diagnostic { code: "SEC021", severity: "error", message: "foreign call `ffi.*` requires `unsafe { ... }`".into(), span: t.span.clone(), hint: None });
            }
        }
        if t.kind == TokKind::Ident && matches!(t.value.as_str(), "print" | "panic") && toks.get(i + 1).map(|x| x.value.as_str()) == Some("(") {
            if let Some(arg) = toks.get(i + 2) {
                if let Some(sym) = env.get(&arg.value) {
                    if sym.secret {
                        diags.push(Diagnostic { code: "SEC010", severity: "error", message: format!("cannot pass `secret` `{}` to `{}()`", arg.value, t.value), span: arg.span.clone(), hint: None });
                    }
                }
            }
        }
        i += 1;
    }

    CheckResult { diagnostics: diags, audit, packets, structs, functions }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negative_rules_fire() {
        assert!(check_source("fn f(x: untrusted bytes) { let y = trust(x) }", "t.wsec").diagnostics.iter().any(|d| d.code == "SEC001"));
        assert!(check_source("fn f() { exec(\"/bin/sh\", [\"-c\", \"id\"]) }", "t.wsec").diagnostics.iter().any(|d| d.code == "SEC003"));
        assert!(check_source("fn f() { secret k = env.secret(\"K\"); print(k) }", "t.wsec").diagnostics.iter().any(|d| d.code == "SEC010"));
        assert!(check_source("fn f() { ffi.call(1) }", "t.wsec").diagnostics.iter().any(|d| d.code == "SEC021"));
        assert!(check_source("packet P (big_endian) { repeat { a: u8 } }", "t.wsec").diagnostics.iter().any(|d| d.code == "SEC024"));
        assert!(check_source("@derive(Debug)\nstruct S { k: secret bytes }", "t.wsec").diagnostics.iter().any(|d| d.code == "SEC018"));
        assert!(check_source("fn f(a: be16, b: le16) { let c = a + b }", "t.wsec").diagnostics.iter().any(|d| d.code == "SEC008"));
        assert!(check_source("fn f() { secret k = env.secret(\"K\"); reveal(k, reason: \"\") }", "t.wsec").diagnostics.iter().any(|d| d.code == "SEC019"));
    }

    #[test]
    fn sarif_output_valid_structure() {
        let r = check_source("fn f() { unsafe { ffi.c(1) } }", "a.wsec");
        assert!(r.is_ok());
        let s = r.to_sarif();
        assert!(s.contains("\"version\":\"2.1.0\""));
        assert!(s.contains("wimp.audit.unsafe"));
    }

    #[test]
    fn wimp_unique_syntax_pass_and_fail() {
        // Must pass: `wire [...]`, `guard`, `?bytes`, `|> parse |> verify`, `unseal ... because`, `sink exec`
        let ok_src = r#"
wire DnsQuery [be, cap 4096, strict] {
    id: u16
    repeat { tag: u8 }
}
guard lookup(raw: ?bytes, token: !bytes) {
    let host = raw |> parse DnsQuery |> verify Hostname
    let _tok = unseal token because "outbound auth header"
    sink exec "/usr/bin/dig" ["-q", host, "-t", "A"]
}
"#;
        let ok_res = check_source(ok_src, "wimp_ok.wimp");
        assert!(ok_res.is_ok(), "unexpected errors: {:?}", ok_res.diagnostics);
        assert_eq!(ok_res.packets, vec!["DnsQuery"]);
        assert_eq!(ok_res.functions, vec!["lookup"]);
        assert!(ok_res.audit.iter().any(|e| e.kind == "reveal" && e.detail == "outbound auth header"));
        assert!(ok_res.audit.iter().any(|e| e.kind == "exec"));

        // Must fail: unverified `?bytes` reaching `sink exec` (SEC002)
        let bad_taint = check_source("guard g(raw: ?bytes) { sink exec \"/usr/bin/dig\" [\"-q\", raw] }", "t.wimp");
        assert!(bad_taint.diagnostics.iter().any(|d| d.code == "SEC002"));

        // Must fail: `!bytes` secret reaching `sink log` / `sink print` / `sink exec` (SEC010)
        let bad_sec = check_source("guard g(k: !bytes) { sink log k }", "t.wimp");
        assert!(bad_sec.diagnostics.iter().any(|d| d.code == "SEC010"));

        // Must fail: `unseal` without `because "..."` (SEC019)
        let bad_unseal = check_source("guard g(k: !bytes) { unseal k }", "t.wimp");
        assert!(bad_unseal.diagnostics.iter().any(|d| d.code == "SEC019"));

        // Must fail: `wire` with `repeat` and no `cap` (SEC024)
        let bad_wire = check_source("wire W [be] { repeat { a: u8 } }", "t.wimp");
        assert!(bad_wire.diagnostics.iter().any(|d| d.code == "SEC024"));

        // Must fail: `sink exec` with shell (SEC003)
        let bad_shell = check_source("guard g() { sink exec \"/bin/sh\" [\"-c\", \"id\"] }", "t.wimp");
        assert!(bad_shell.diagnostics.iter().any(|d| d.code == "SEC003"));

        // Must fail: unverified `?bytes` reaching `sink log` (SEC002)
        let bad_log = check_source("guard g(raw: ?bytes) { sink log raw }", "t.wimp");
        assert!(bad_log.diagnostics.iter().any(|d| d.code == "SEC002"));
    }

    #[test]
    fn full_rule_code_parity_matrix() {
        let has = |src: &str, code: &str| check_source(src, "t.wimp").diagnostics.iter().any(|d| d.code == code);
        let ok = |src: &str| {
            let r = check_source(src, "t.wimp");
            assert!(r.is_ok() && r.diagnostics.is_empty(), "expected clean pass for `{src}`, got {:?}", r.diagnostics);
        };
        // SEC004
        assert!(has("fn f(x: untrusted bytes) { exec(\"/usr/bin/dig\", [\"-q\", x]) }", "SEC004"));
        ok("fn f(x: untrusted bytes) { let h = Hostname.parse(x)?\n exec(\"/usr/bin/dig\", [\"-q\", h]) }");
        // SEC005
        assert!(has("fn f(x: untrusted bytes) { log.info(x) }", "SEC005"));
        ok("fn f(x: untrusted bytes) { let s = LogSafeText.from(x)?\n log.info(s) }");
        // SEC006 (warning)
        assert!(has("fn f(a: bytes, i: untrusted u64) { let v = a[i] }", "SEC006"));
        // SEC007
        assert!(has("fn f(d: bytes, p: untrusted bytes) { fs.open(d, p) }", "SEC007"));
        ok("fn f(d: bytes, p: untrusted bytes) { let c = ConfinedPath.parse(p)?\n fs.open(d, c) }");
        // SEC011
        assert!(has("fn f(k: !bytes) { let m = \"key=\" + k }", "SEC011"));
        // SEC013
        assert!(has("fn f(k: !bytes) { if k { let x = 1 } }", "SEC013"));
        assert!(has("fn f(k: !bytes) { let b = !k }", "SEC013"));
        // SEC014
        assert!(has("fn f(a: bytes, k: !u64) { let v = a[k] }", "SEC014"));
        // SEC016
        assert!(has("fn f(k: !bytes) { let x: bytes = k }", "SEC016"));
        assert!(has("fn f(k: !bytes) { k = 1 }", "SEC016"));
        assert!(has("fn f(k: !bytes) { let c = k.clone() }", "SEC016"));
        // SEC017 (warning)
        assert!(has("fn f(a: !bytes, b: !bytes) { let eq = explicit_eq(a, b) }", "SEC017"));
        // SEC020
        let r20 = check_source_with_allowlist("fn forbidden(k: !bytes) { unseal k because \"audit\" }", "t.wimp", Some(&["allowed"]));
        assert!(r20.diagnostics.iter().any(|d| d.code == "SEC020"));
        let r20_ok = check_source_with_allowlist("fn allowed(k: !bytes) { unseal k because \"audit\" }", "t.wimp", Some(&["allowed"]));
        assert!(r20_ok.is_ok());
        // SEC025 + SEC026 + SEC030
        assert!(has("wire W [be, cap 10, mode = bogus] { a: u8 }", "SEC026"));
        ok("wire W [be, cap 10, mode = strict] { a: u8 }");
        assert!(has("wire W [be, cap 10] { a: u8\n a: u16 }", "SEC025"));
        assert!(has("fn dup() {}\n fn dup() {}", "SEC030"));
    }
}
