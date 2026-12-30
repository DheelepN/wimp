// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-dependency native Rust compiler frontend for WIMP (`wimp-core`).
//!
//! Pipeline: Lexer (DoS-capped) -> Recursive-descent AST Parser (depth/node-capped)
//! -> Flow-sensitive AST Typechecker -> Typed IR (`ir::IrProgram`)
//! -> Deterministic JSON, SARIF 2.1.0, and IR-driven codegen.

pub mod ast;
pub mod codegen;
pub mod ir;
pub mod parser;
pub mod typecheck;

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
        let mut s = format!(
            "{}[{}]: {}\n  --> {}:{}:{}",
            self.severity, self.code, self.message, self.span.file, self.span.line, self.span.col
        );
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
                let esc_msg = json_escape(&format!(
                    "audit[{}] in `{}`{}",
                    e.kind,
                    e.function,
                    if e.detail.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", e.detail)
                    }
                ));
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

const MULTI_OPS: &[&str] = &[
    "|>", "=>", "->", "==", "!=", "<=", ">=", "&&", "||", "<<", ">>", ":=", "+=", "-=", "::",
];

pub fn tokenize(src: &str, file: &str) -> Result<Vec<Token>, Diagnostic> {
    if src.len() > MAX_SOURCE_BYTES {
        return Err(Diagnostic {
            code: "SEC900",
            severity: "error",
            message: format!("source exceeds limit ({MAX_SOURCE_BYTES} bytes)"),
            span: Span {
                file: file.to_string(),
                line: 1,
                col: 1,
            },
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
                    span: Span {
                        file: file.into(),
                        line: sl,
                        col: sc,
                    },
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
                span: Span {
                    file: file.into(),
                    line,
                    col,
                },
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
                        b'n' => {
                            s.push('\n');
                            i += 2;
                            col += 2;
                        }
                        b'r' => {
                            s.push('\r');
                            i += 2;
                            col += 2;
                        }
                        b't' => {
                            s.push('\t');
                            i += 2;
                            col += 2;
                        }
                        b'\\' => {
                            s.push('\\');
                            i += 2;
                            col += 2;
                        }
                        b'"' => {
                            s.push('"');
                            i += 2;
                            col += 2;
                        }
                        b'0' => {
                            s.push('\0');
                            i += 2;
                            col += 2;
                        }
                        b'x' if i + 3 < b.len() => {
                            let hs = std::str::from_utf8(&b[i + 2..i + 4]).unwrap_or("");
                            let v = u8::from_str_radix(hs, 16).map_err(|_| Diagnostic {
                                code: "SEC901",
                                severity: "error",
                                message: format!("invalid hex escape '\\x{hs}'"),
                                span: Span {
                                    file: file.into(),
                                    line,
                                    col,
                                },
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
                                span: Span {
                                    file: file.into(),
                                    line,
                                    col,
                                },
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
                        span: Span {
                            file: file.into(),
                            line: sl,
                            col: sc,
                        },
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
                    span: Span {
                        file: file.into(),
                        line: sl,
                        col: sc,
                    },
                    hint: None,
                });
            }
            tokens.push(Token {
                kind: TokKind::Str,
                value: s,
                span: Span {
                    file: file.into(),
                    line: sl,
                    col: sc,
                },
            });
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
                        span: Span {
                            file: file.into(),
                            line: sl,
                            col: sc,
                        },
                        hint: None,
                    });
                }
            } else {
                while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
                    i += 1;
                    col += 1;
                }
            }
            tokens.push(Token {
                kind: TokKind::Int,
                value: src[st..i].into(),
                span: Span {
                    file: file.into(),
                    line: sl,
                    col: sc,
                },
            });
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == b'_' {
            let (sl, sc, st) = (line, col, i);
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
                col += 1;
            }
            tokens.push(Token {
                kind: TokKind::Ident,
                value: src[st..i].into(),
                span: Span {
                    file: file.into(),
                    line: sl,
                    col: sc,
                },
            });
            continue;
        }
        let mut matched = false;
        for &op in MULTI_OPS {
            if src[i..].starts_with(op) {
                tokens.push(Token {
                    kind: TokKind::Op,
                    value: op.into(),
                    span: Span {
                        file: file.into(),
                        line,
                        col,
                    },
                });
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
            tokens.push(Token {
                kind: TokKind::Op,
                value: (ch as char).to_string(),
                span: Span {
                    file: file.into(),
                    line,
                    col,
                },
            });
            i += 1;
            col += 1;
            continue;
        }
        return Err(Diagnostic {
            code: "SEC905",
            severity: "error",
            message: format!("unexpected character {:?}", ch as char),
            span: Span {
                file: file.into(),
                line,
                col,
            },
            hint: None,
        });
    }
    tokens.push(Token {
        kind: TokKind::Eof,
        value: String::new(),
        span: Span {
            file: file.into(),
            line,
            col,
        },
    });
    Ok(tokens)
}

// ============================================================
// Public Compiler Pipeline Entry Points
// ============================================================

/// Lex and parse `src` into a typed [`ast::Program`].
pub fn parse_source(src: &str, file: &str) -> Result<ast::Program, Diagnostic> {
    let toks = tokenize(src, file)?;
    parser::parse_program(&toks, file)
}

/// Lex, parse, and typecheck `src` into a lowered [`ir::IrProgram`].
pub fn compile_to_ir_lossy(
    src: &str,
    file: &str,
    reveal_allowlist: Option<&[&str]>,
) -> ir::IrProgram {
    let toks = match tokenize(src, file) {
        Ok(t) => t,
        Err(d) => {
            return ir::IrProgram {
                filename: file.to_string(),
                layouts: vec![],
                structs: vec![],
                functions: vec![],
                audit: vec![],
                diagnostics: vec![d],
            };
        }
    };
    let prog = match parser::parse_program(&toks, file) {
        Ok(p) => p,
        Err(d) => {
            return ir::IrProgram {
                filename: file.to_string(),
                layouts: vec![],
                structs: vec![],
                functions: vec![],
                audit: vec![],
                diagnostics: vec![d],
            };
        }
    };
    typecheck::check_program(&prog, reveal_allowlist)
}

/// Compile `src` into a clean [`ir::IrProgram`], returning `Err(CheckResult)` if any error fires.
pub fn compile_to_ir(src: &str, file: &str) -> Result<ir::IrProgram, CheckResult> {
    let ir = compile_to_ir_lossy(src, file, None);
    if ir.is_ok() {
        Ok(ir)
    } else {
        Err(ir.to_check_result())
    }
}

/// Lex, parse into AST, typecheck into IR, and enforce all core security rules.
pub fn check_source(src: &str, file: &str) -> CheckResult {
    check_source_with_allowlist(src, file, None)
}

/// Same as [`check_source`], optionally restricting `reveal()`/`unseal` to `allowlist` functions.
pub fn check_source_with_allowlist(
    src: &str,
    file: &str,
    reveal_allowlist: Option<&[&str]>,
) -> CheckResult {
    compile_to_ir_lossy(src, file, reveal_allowlist).to_check_result()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negative_rules_fire() {
        assert!(check_source("guard f(x: ?bytes) { let y = trust(x) }", "t.wsec")
            .diagnostics
            .iter()
            .any(|d| d.code == "SEC001"));
        assert!(check_source("guard f() { sink exec \"/bin/sh\" [\"-c\", \"id\"] }", "t.wsec")
            .diagnostics
            .iter()
            .any(|d| d.code == "SEC003"));
        assert!(check_source("guard f() { let k: !bytes = env.secret(\"K\"); sink print k }", "t.wsec")
            .diagnostics
            .iter()
            .any(|d| d.code == "SEC010"));
        assert!(check_source("guard f() { ffi.call(1) }", "t.wsec")
            .diagnostics
            .iter()
            .any(|d| d.code == "SEC021"));
        assert!(check_source("wire P [be] { repeat { a: u8 } }", "t.wsec")
            .diagnostics
            .iter()
            .any(|d| d.code == "SEC024"));
        assert!(check_source("@derive(Debug)\nstruct S { k: !bytes }", "t.wsec")
            .diagnostics
            .iter()
            .any(|d| d.code == "SEC018"));
        assert!(check_source("guard f(a: be16, b: le16) { let c = a + b }", "t.wsec")
            .diagnostics
            .iter()
            .any(|d| d.code == "SEC008"));
        assert!(check_source("guard f() { let k: !bytes = env.secret(\"K\"); unseal k because \"\" }", "t.wsec")
            .diagnostics
            .iter()
            .any(|d| d.code == "SEC019"));
    }

    #[test]
    fn legacy_syntax_rejected_with_hints() {
        let cases = [
            ("packet P [be] { a: u8 }", "SEC911"),
            ("fn f() {}", "SEC911"),
            ("wire P (be) { a: u8 }", "SEC910"),
            ("wire P [big_endian] { a: u8 }", "SEC912"),
            ("wire P [little_endian] { a: u8 }", "SEC912"),
            ("wire P [be, expand_budget = 64] { a: u8 }", "SEC912"),
            ("guard f(x: untrusted bytes) {}", "SEC910"),
            ("guard f(k: secret bytes) {}", "SEC910"),
            ("guard f() { secret k = env.secret(\"K\") }", "SEC910"),
            ("guard f(k: !bytes) { reveal(k, reason: \"x\") }", "SEC911"),
        ];
        for (src, expected) in cases {
            let r = check_source(src, "legacy.wimp");
            assert!(
                !r.is_ok() && r.diagnostics.iter().any(|d| d.code == expected),
                "expected {expected} for `{src}`, got {:?}",
                r.diagnostics
            );
        }
    }

    #[test]
    fn sarif_output_valid_structure() {
        let r = check_source("guard f() { unsafe { ffi.c(1) } }", "a.wsec");
        assert!(r.is_ok());
        let s = r.to_sarif();
        assert!(s.contains("\"version\":\"2.1.0\""));
        assert!(s.contains("wimp.audit.unsafe"));
    }

    #[test]
    fn wimp_unique_syntax_pass_and_fail() {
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
        assert!(ok_res
            .audit
            .iter()
            .any(|e| e.kind == "reveal" && e.detail == "outbound auth header"));
        assert!(ok_res.audit.iter().any(|e| e.kind == "exec"));

        let bad_taint = check_source(
            "guard g(raw: ?bytes) { sink exec \"/usr/bin/dig\" [\"-q\", raw] }",
            "t.wimp",
        );
        assert!(bad_taint.diagnostics.iter().any(|d| d.code == "SEC002"));

        let bad_sec = check_source("guard g(k: !bytes) { sink log k }", "t.wimp");
        assert!(bad_sec.diagnostics.iter().any(|d| d.code == "SEC010"));

        let bad_unseal = check_source("guard g(k: !bytes) { unseal k }", "t.wimp");
        assert!(bad_unseal.diagnostics.iter().any(|d| d.code == "SEC019"));

        let bad_wire = check_source("wire W [be] { repeat { a: u8 } }", "t.wimp");
        assert!(bad_wire.diagnostics.iter().any(|d| d.code == "SEC024"));

        let bad_shell = check_source("guard g() { sink exec \"/bin/sh\" [\"-c\", \"id\"] }", "t.wimp");
        assert!(bad_shell.diagnostics.iter().any(|d| d.code == "SEC003"));

        let bad_log = check_source("guard g(raw: ?bytes) { sink log raw }", "t.wimp");
        assert!(bad_log.diagnostics.iter().any(|d| d.code == "SEC002"));
    }

    #[test]
    fn full_rule_code_parity_matrix() {
        let has = |src: &str, code: &str| {
            check_source(src, "t.wimp")
                .diagnostics
                .iter()
                .any(|d| d.code == code)
        };
        let ok = |src: &str| {
            let r = check_source(src, "t.wimp");
            assert!(
                r.is_ok() && r.diagnostics.is_empty(),
                "expected clean pass for `{src}`, got {:?}",
                r.diagnostics
            );
        };
        assert!(has("guard f(x: ?bytes) { exec(\"/usr/bin/dig\", [\"-q\", x]) }", "SEC004"));
        ok("guard f(x: ?bytes) { let h = x |> verify Hostname\n sink exec \"/usr/bin/dig\" [\"-q\", h] }");
        assert!(has("guard f(x: ?bytes) { sink print x }", "SEC005"));
        assert!(has("guard f(x: ?bytes) { sink csv x }", "SEC005"));
        ok("guard f(x: ?bytes) { let s = x |> verify LogSafeText\n sink log s }");
        ok("guard f(x: ?bytes) { let c = x |> verify CsvSafeCell\n sink csv c }");
        assert!(has("guard f(a: bytes, i: ?u64) { let v = a[i] }", "SEC006"));
        assert!(has("guard f(d: bytes, p: ?bytes) { fs.open(d, p) }", "SEC007"));
        ok("guard f(d: bytes, p: ?bytes) { let c = p |> verify ConfinedPath\n fs.open(d, c) }");
        assert!(has("guard f(k: !bytes) { let m = \"key=\" + k }", "SEC011"));
        assert!(has("guard f(k: !bytes) { if k { let x = 1 } }", "SEC013"));
        assert!(has("guard f(k: !bytes) { let b = !k }", "SEC013"));
        assert!(has("guard f(a: bytes, k: !u64) { let v = a[k] }", "SEC014"));
        assert!(has("guard f(k: !bytes) { let x: bytes = k }", "SEC016"));
        assert!(has("guard f(k: !bytes) { k = 1 }", "SEC016"));
        assert!(has("guard f(k: !bytes) { let c = k.clone() }", "SEC016"));
        assert!(has("guard f(a: !bytes, b: !bytes) { let eq = explicit_eq(a, b) }", "SEC017"));
        let r20 = check_source_with_allowlist(
            "guard forbidden(k: !bytes) { unseal k because \"audit\" }",
            "t.wimp",
            Some(&["allowed"]),
        );
        assert!(r20.diagnostics.iter().any(|d| d.code == "SEC020"));
        let r20_ok = check_source_with_allowlist(
            "guard allowed(k: !bytes) { unseal k because \"audit\" }",
            "t.wimp",
            Some(&["allowed"]),
        );
        assert!(r20_ok.is_ok());
        assert!(has("wire W [be, cap 10, mode = bogus] { a: u8 }", "SEC026"));
        ok("wire W [be, cap 10, mode = strict] { a: u8 }");
        assert!(has("wire W [be, cap 10] { a: u8\n a: u16 }", "SEC025"));
        assert!(has("guard dup() {}\n guard dup() {}", "SEC030"));
    }

    #[test]
    fn ast_flow_scoping_and_ir_lowering() {
        // Branch-local bindings must NOT leak across `if`/`else`
        let branch_src = r#"
guard f(flag: bool, k: !bytes) {
    if flag {
        let local = k
    } else {
        sink log local
    }
}
"#;
        let br = check_source(branch_src, "branch.wimp");
        assert!(br.is_ok(), "branch-scoped `local` leaked into else arm: {:?}", br.diagnostics);

        // Nested `repeat` inside `if` / `match` must still trigger SEC024
        let nested_rep = "wire P [be] { kind: u8\n match kind { 1 => { repeat { a: u8 } } _ => reject } }";
        assert!(check_source(nested_rep, "nested.wsec")
            .diagnostics
            .iter()
            .any(|d| d.code == "SEC024"));

        // Unknown validator in `|> verify` must NOT silently strip untrusted taint
        let fake_verify = "guard g(raw: ?bytes) { let h = raw |> verify BogusValidator\n sink exec \"/usr/bin/dig\" [\"-q\", h] }";
        let fv = check_source(fake_verify, "fake.wimp");
        assert!(!fv.is_ok());

        // Secret-sized wire field triggers SEC015
        let sec_len = "wire P [be] { n: !u8\n payload: bytes[n] }";
        assert!(check_source(sec_len, "seclen.wsec")
            .diagnostics
            .iter()
            .any(|d| d.code == "SEC015"));

        // Secret inside struct propagates through field access
        let struct_sec = "struct Cfg { key: !bytes }\nguard f(c: Cfg) { sink print c.key }";
        assert!(check_source(struct_sec, "ssec.wimp")
            .diagnostics
            .iter()
            .any(|d| d.code == "SEC010"));
    }
}
