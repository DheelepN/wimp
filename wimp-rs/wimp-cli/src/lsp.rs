// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-dependency stdio JSON-RPC Language Server Protocol server (`wimp lsp`).
//!
//! Tracks per-document text for `didOpen`/`didChange`, emits live diagnostics,
//! and provides per-symbol taint/secret/keyword hover details.

use std::collections::HashMap;
use std::io::{self, BufRead, Read, Write};

use wimp_core::{check_source, tokenize, TokKind};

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
                    for _ in 0..4 { hex.push(chars.next()?); }
                    if let Ok(v) = u32::from_str_radix(&hex, 16) {
                        if let Some(ch) = char::from_u32(v) { out.push(ch); }
                    }
                }
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

fn extract_num(json: &str, key: &str) -> Option<usize> {
    let needle = format!("\"{key}\"");
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn extract_id(json: &str) -> String {
    if let Some(idx) = json.find("\"id\"") {
        let rest = &json[idx + 4..];
        if let Some(colon) = rest.find(':') {
            let after = rest[colon + 1..].trim_start();
            let end = after.find([',', '}', '\n', '\r']).unwrap_or(after.len());
            let token = after[..end].trim();
            if !token.is_empty() { return token.to_owned(); }
        }
    }
    "null".to_owned()
}

fn symbol_hover(src: &str, line0: usize, col0: usize) -> String {
    let line = src.lines().nth(line0).unwrap_or("");
    let bytes = line.as_bytes();
    let pos = col0.min(bytes.len());
    let mut l = pos;
    while l > 0 && (bytes[l - 1].is_ascii_alphanumeric() || bytes[l - 1] == b'_') { l -= 1; }
    let mut r = pos;
    while r < bytes.len() && (bytes[r].is_ascii_alphanumeric() || bytes[r] == b'_') { r += 1; }
    let word = &line[l..r];
    match word {
        "wire" => return "**`wire Name [endian, cap N, mode]`** — pure declarative binary layout (no IO). `repeat` requires `cap N` (`SEC024`).".into(),
        "guard" => return "**`guard`** — boundary function enforcing `?T` (untrusted) and `!T` (secret) taint tracking.".into(),
        "unseal" => return "**`unseal expr because \"reason\"`** — audited secret reveal logged to SARIF 2.1.0 (`SEC019` if reason empty).".into(),
        "sink" => return "**`sink exec|log|print|csv|http|sql|fs`** — explicit boundary exit; blocks shells (`SEC003`), untrusted `?T` (`SEC002`/`SEC005`/`SEC007`), and secrets (`SEC010`).".into(),
        "Hostname" | "ConfinedPath" | "LogSafeText" | "CsvSafeCell" | "StrictJson" | "SafeUrl" | "StrictUtf8" | "EmailAddr" | "PublicIpAddr" | "IpAddr" | "Cidr" => {
            return format!("**`{word}`** — typed WIMP validator that clears untrusted `?T` taint when used via `|> verify {word}` or `{word}.parse(...)`.");
        }
        _ => {}
    }
    // Check declared parameter/binding taint state inside current source
    if !word.is_empty() {
        if let Ok(toks) = tokenize(src, "hover") {
            for (i, t) in toks.iter().enumerate() {
                if t.kind == TokKind::Ident && t.value == word {
                    if toks.get(i + 1).map(|x| x.value.as_str()) == Some(":") {
                        let sig = toks.get(i + 2).map(|x| x.value.as_str()).unwrap_or("");
                        if sig == "?" {
                            return format!("**`{word}`**: `?` **untrusted** — must pass `|> verify <Validator>` before `sink exec`, `sink log`, `sink print`, or `sink csv`.");
                        }
                        if sig == "!" {
                            return format!("**`{word}`**: `!` **secret** — cannot pass to `sink print`, `sink log`, `sink csv`, `sink exec`, `==`, `/`, or `%`.");
                        }
                    }
                    if i > 0 && toks[i - 1].value == "let" {
                        let line_txt = src.lines().nth(t.span.line.saturating_sub(1)).unwrap_or("");
                        if line_txt.contains("verify ") {
                            return format!("**`{word}`**: **verified** safe value (taint cleared by `|> verify`).");
                        }
                    }
                }
            }
        }
    }
    "**WIMP** — external inputs start `?` untrusted; `!` secrets cannot leak; `unseal` logs a mandatory reason in SARIF 2.1.0.".into()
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
            col0 + 1, json_esc(d.code), json_esc(&d.message),
        ));
    }
    format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{{\"uri\":\"{}\",\"diagnostics\":[{}]}}}}",
        json_esc(uri), items.join(",")
    )
}

fn code_actions_for(uri: &str, text: &str) -> String {
    let res = check_source(text, uri);
    let mut actions = Vec::new();
    for d in &res.diagnostics {
        let line0 = d.span.line.saturating_sub(1);
        let col0 = d.span.col.saturating_sub(1);
        let (title, replacement, start_c, end_c) = match d.code {
            "SEC019" => {
                let ln = text.lines().nth(line0).unwrap_or("");
                let end = ln.len();
                ("WIMP: Add mandatory `because \"audit reason\"`", " because \"audit reason\"", end, end)
            }
            "SEC024" => {
                let ln = text.lines().nth(line0).unwrap_or("");
                if let Some(pos) = ln.find(']') {
                    ("WIMP: Add `cap 4096` expansion budget", ", cap 4096", pos, pos)
                } else if let Some(pos) = ln.find(')') {
                    ("WIMP: Add `expand_budget = 4096`", ", expand_budget = 4096", pos, pos)
                } else {
                    continue;
                }
            }
            "SEC002" => ("WIMP: Suggest `|> verify Hostname` before sink", " |> verify Hostname", col0, col0),
            "SEC005" => ("WIMP: Suggest `LogSafeText.from(...)`", "LogSafeText.from(", col0, col0),
            _ => continue,
        };
        actions.push(format!(
            "{{\"title\":\"{}\",\"kind\":\"quickfix\",\"diagnostics\":[{{\"range\":{{\"start\":{{\"line\":{line0},\"character\":{col0}}},\"end\":{{\"line\":{line0},\"character\":{}}}}},\"code\":\"{}\",\"source\":\"wimp\",\"message\":\"{}\"}}],\"edit\":{{\"changes\":{{\"{}\":[{{\"range\":{{\"start\":{{\"line\":{line0},\"character\":{start_c}}},\"end\":{{\"line\":{line0},\"character\":{end_c}}}}},\"newText\":\"{}\"}}]}}}}}}",
            json_esc(title),
            col0 + 1,
            json_esc(d.code),
            json_esc(&d.message),
            json_esc(uri),
            json_esc(replacement),
        ));
    }
    format!("[{}]", actions.join(","))
}

fn handle_message(msg: &str, docs: &mut HashMap<String, String>) -> Option<Vec<String>> {
    let method = extract_str(msg, "method").unwrap_or_default();
    let id = extract_id(msg);
    match method.as_str() {
        "initialize" => Some(vec![format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"capabilities\":{{\"textDocumentSync\":1,\"hoverProvider\":true,\"codeActionProvider\":true}},\"serverInfo\":{{\"name\":\"wimp-lsp\",\"version\":\"0.3.0-alpha.1\"}}}}}}"
        )]),
        "initialized" => None,
        "textDocument/didOpen" | "textDocument/didChange" => {
            let uri = extract_str(msg, "uri")?;
            let text = extract_str(msg, "text").unwrap_or_default();
            docs.insert(uri.clone(), text.clone());
            Some(vec![diagnostics_notification(&uri, &text)])
        }
        "textDocument/hover" => {
            let uri = extract_str(msg, "uri").unwrap_or_default();
            let line = extract_num(msg, "line").unwrap_or(0);
            let ch = extract_num(msg, "character").unwrap_or(0);
            let md = docs.get(&uri).map(|s| symbol_hover(s, line, ch)).unwrap_or_else(|| symbol_hover("", 0, 0));
            Some(vec![format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"contents\":{{\"kind\":\"markdown\",\"value\":\"{}\"}}}}}}",
                json_esc(&md)
            )])
        }
        "textDocument/codeAction" => {
            let uri = extract_str(msg, "uri").unwrap_or_default();
            let actions = docs.get(&uri).map(|s| code_actions_for(&uri, s)).unwrap_or_else(|| "[]".into());
            Some(vec![format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{actions}}}")])
        }
        "shutdown" => Some(vec![format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":null}}")]),
        "exit" => None,
        _ => if id != "null" { Some(vec![format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":null}}")]) } else { None },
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
    let mut docs: HashMap<String, String> = HashMap::new();

    loop {
        let mut content_len: usize = 0;
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => return 0,
                Ok(_) => {
                    let t = line.trim();
                    if t.is_empty() { break; }
                    if let Some(v) = t.strip_prefix("Content-Length:") {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
                Err(_) => return 1,
            }
        }
        if content_len == 0 || content_len > MAX_LSP_BYTES { continue; }
        let mut body = vec![0u8; content_len];
        if reader.read_exact(&mut body).is_err() { return 1; }
        let Ok(msg) = String::from_utf8(body) else { continue };
        let is_exit = extract_str(&msg, "method").as_deref() == Some("exit");
        if let Some(replies) = handle_message(&msg, &mut docs) {
            for r in replies {
                if write_msg(&mut writer, &r).is_err() { return 1; }
            }
        }
        if is_exit { return 0; }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsp_tracks_symbol_taint_on_hover() {
        let mut docs = HashMap::new();
        let src = "guard g(raw: ?bytes, key: !bytes) {\n    let host = raw |> verify Hostname\n    sink log key\n}";
        let open = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":\"file:///t.wimp\",\"text\":\"{}\"}}}}}}",
            json_esc(src)
        );
        let d = handle_message(&open, &mut docs).unwrap();
        assert!(d[0].contains("SEC010"));

        let h_raw = handle_message(r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///t.wimp"},"position":{"line":0,"character":9}}}"#, &mut docs).unwrap();
        assert!(h_raw[0].contains("untrusted"));

        let h_key = handle_message(r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///t.wimp"},"position":{"line":0,"character":22}}}"#, &mut docs).unwrap();
        assert!(h_key[0].contains("secret"));

        let h_host = handle_message(r#"{"jsonrpc":"2.0","id":4,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///t.wimp"},"position":{"line":1,"character":9}}}"#, &mut docs).unwrap();
        assert!(h_host[0].contains("verified"));

        // Quick-fixes + <100 ms diagnostic latency check
        let t0 = std::time::Instant::now();
        let bad = "wire W [be] { repeat { a: u8 } }\nguard f(k: !bytes) { unseal k }";
        let open2 = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":\"file:///q.wimp\",\"text\":\"{}\"}}}}}}",
            json_esc(bad)
        );
        let d2 = handle_message(&open2, &mut docs).unwrap();
        let dt_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(dt_ms < 100.0, "LSP check took {dt_ms:.2} ms (>= 100 ms)");
        assert!(d2[0].contains("SEC024") && d2[0].contains("SEC019"));
        let ca = handle_message(r#"{"jsonrpc":"2.0","id":5,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///q.wimp"}}}"#, &mut docs).unwrap();
        assert!(ca[0].contains("cap 4096") && ca[0].contains("because"));
    }
}
