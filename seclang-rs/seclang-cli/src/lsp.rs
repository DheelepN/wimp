// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-dependency stdio JSON-RPC Language Server Protocol MVP (`seclang lsp`).
//!
//! Supports:
//! - `initialize` / `initialized` / `shutdown` / `exit`
//! - `textDocument/didOpen` & `textDocument/didChange` -> `publishDiagnostics`
//! - `textDocument/hover` (surfaces untrusted/secret/reveal/audit semantics)

use std::io::{self, BufRead, Read, Write};

use seclang_core::check_source;

const MAX_LSP_BYTES: usize = 1_048_576;

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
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

/// Minimal string field extractor for flat/nested LSP JSON-RPC payloads.
fn extract_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = after[1..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex = String::new();
                    for _ in 0..4 {
                        hex.push(chars.next()?);
                    }
                    if let Ok(v) = u32::from_str_radix(&hex, 16) {
                        if let Some(ch) = char::from_u32(v) {
                            out.push(ch);
                        }
                    }
                }
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

fn extract_id(json: &str) -> String {
    if let Some(idx) = json.find("\"id\"") {
        let rest = &json[idx + 4..];
        if let Some(colon) = rest.find(':') {
            let after = rest[colon + 1..].trim_start();
            let end = after.find([',', '}', '\n', '\r']).unwrap_or(after.len());
            let token = after[..end].trim();
            if !token.is_empty() {
                return token.to_owned();
            }
        }
    }
    "null".to_owned()
}

pub fn diagnostics_notification(uri: &str, text: &str) -> String {
    let res = check_source(text, uri);
    let mut items = Vec::new();
    for d in &res.diagnostics {
        let line0 = d.span.line.saturating_sub(1);
        let col0 = d.span.col.saturating_sub(1);
        let sev = if d.severity == "error" { 1 } else { 2 };
        items.push(format!(
            "{{\"range\":{{\"start\":{{\"line\":{line0},\"character\":{col0}}},\"end\":{{\"line\":{line0},\"character\":{}}}}},\"severity\":{sev},\"code\":\"{}\",\"source\":\"wimp\",\"message\":\"{}\"}}",
            col0 + 1,
            json_esc(d.code),
            json_esc(&d.message),
        ));
    }
    format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{{\"uri\":\"{}\",\"diagnostics\":[{}]}}}}",
        json_esc(uri),
        items.join(",")
    )
}

fn handle_message(msg: &str) -> Option<Vec<String>> {
    let method = extract_str(msg, "method").unwrap_or_default();
    let id = extract_id(msg);
    match method.as_str() {
        "initialize" => Some(vec![format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"capabilities\":{{\"textDocumentSync\":1,\"hoverProvider\":true}},\"serverInfo\":{{\"name\":\"wimp-lsp\",\"version\":\"0.2.0-alpha.1\"}}}}}}"
        )]),
        "initialized" => None,
        "textDocument/didOpen" | "textDocument/didChange" => {
            let uri = extract_str(msg, "uri")?;
            let text = extract_str(msg, "text").unwrap_or_default();
            Some(vec![diagnostics_notification(&uri, &text)])
        }
        "textDocument/hover" => Some(vec![format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"contents\":{{\"kind\":\"markdown\",\"value\":\"**WIMP static boundary checker** — external inputs start `untrusted`; `secret` values cannot leak to print/log/panic; `reveal()` logs a mandatory reason in SARIF 2.1.0.\"}}}}}}"
        )]),
        "shutdown" => Some(vec![format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":null}}")]),
        "exit" => None,
        _ => {
            if id != "null" {
                Some(vec![format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":null}}")])
            } else {
                None
            }
        }
    }
}

fn write_msg(out: &mut impl Write, payload: &str) -> io::Result<()> {
    write!(out, "Content-Length: {}\r\n\r\n{}", payload.len(), payload)?;
    out.flush()
}

pub fn run_lsp() -> i32 {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let stdout = io::stdout();
    let mut writer = stdout.lock();

    loop {
        let mut content_len: usize = 0;
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => return 0,
                Ok(_) => {
                    let t = line.trim();
                    if t.is_empty() {
                        break;
                    }
                    if let Some(v) = t.strip_prefix("Content-Length:") {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
                Err(_) => return 1,
            }
        }
        if content_len == 0 || content_len > MAX_LSP_BYTES {
            continue;
        }
        let mut body = vec![0u8; content_len];
        if reader.read_exact(&mut body).is_err() {
            return 1;
        }
        let Ok(msg) = String::from_utf8(body) else { continue };
        let is_exit = extract_str(&msg, "method").as_deref() == Some("exit");
        if let Some(replies) = handle_message(&msg) {
            for r in replies {
                if write_msg(&mut writer, &r).is_err() {
                    return 1;
                }
            }
        }
        if is_exit {
            return 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsp_initialize_and_diagnostics() {
        let init = handle_message(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#).unwrap();
        assert!(init[0].contains("wimp-lsp"));
        assert!(init[0].contains("hoverProvider"));

        let open = handle_message(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///a.sec","text":"fn f(x: untrusted bytes) { let y = trust(x) }"}}}"#,
        )
        .unwrap();
        assert!(open[0].contains("publishDiagnostics"));
        assert!(open[0].contains("SEC001"));
    }
}
