// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-dependency WebAssembly bridge exposing the real WIMP compiler (`seclang-core`)
//! and hardened wire-protocol runtime (`seclang-runtime`) directly to browsers and Node.
//!
//! No `wasm-bindgen`, no JS mirror, no OS clock calls (safe for `wasm32-unknown-unknown`).
//! Calling convention:
//! 1. Caller allocates input buffers with `wimp_alloc(len)` and copies UTF-8 bytes into memory.
//! 2. Caller invokes an entry point returning the byte length of the UTF-8 JSON output.
//! 3. Caller reads `wimp_last_len()` bytes from `wimp_last_ptr()` and frees input buffers with `wimp_free`.

use std::cell::RefCell;
use std::slice;

use seclang_core::codegen::emit_rust_crate_from_source;
use seclang_core::check_source;
use seclang_runtime::parser_api::{decode_hex, parse_to_json, SUPPORTED_PROTOCOLS};
use seclang_runtime::{
    http1_parse_stream, CanonicalMode, ConfinedPath, CsvSafeCell, DnsMessage, Hostname,
    LinearRegex, LogSafeText,
};

const MAX_ALLOC_BYTES: usize = 4 * 1024 * 1024;
const WIMP_VERSION: &str = "0.2.0-alpha.1";

thread_local! {
    static LAST_OUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn store_json(s: String) -> usize {
    let bytes = s.into_bytes();
    let len = bytes.len();
    LAST_OUT.with(|cell| {
        *cell.borrow_mut() = bytes;
    });
    len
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

fn json_str_array(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|s| format!("\"{}\"", json_escape(s))).collect();
    format!("[{}]", parts.join(","))
}

/// Pure-Rust compiler/codegen JSON builder (no unsafe, directly unit-testable).
pub fn compile_source_json(src: &str, filename: &str) -> String {
    let fname = if filename.trim().is_empty() { "editor.wimp" } else { filename.trim() };
    let res = check_source(src, fname);
    let ok = res.is_ok();
    let module_stem = fname
        .rsplit('/')
        .next()
        .unwrap_or(fname)
        .split('.')
        .next()
        .unwrap_or("module");
    let (_, generated_rust) = emit_rust_crate_from_source(&res, module_stem, src);

    let diags_json: Vec<String> = res
        .diagnostics
        .iter()
        .map(|d| {
            let hint = match d.hint {
                Some(h) => format!("\"{}\"", json_escape(h)),
                None => "null".to_string(),
            };
            format!(
                "{{\"code\":\"{}\",\"severity\":\"{}\",\"file\":\"{}\",\"line\":{},\"col\":{},\"message\":\"{}\",\"hint\":{}}}",
                json_escape(d.code),
                json_escape(d.severity),
                json_escape(&d.span.file),
                d.span.line,
                d.span.col,
                json_escape(&d.message),
                hint
            )
        })
        .collect();

    let audit_entries_json: Vec<String> = res
        .audit
        .iter()
        .map(|e| {
            format!(
                "{{\"kind\":\"{}\",\"function\":\"{}\",\"line\":{},\"col\":{},\"detail\":\"{}\"}}",
                json_escape(e.kind),
                json_escape(&e.function),
                e.span.line,
                e.span.col,
                json_escape(&e.detail)
            )
        })
        .collect();

    let audit_summary = res.to_audit_json(fname);
    let sarif = res.to_sarif();

    format!(
        "{{\"version\":\"{WIMP_VERSION}\",\"ok\":{ok},\"source_bytes\":{},\"packets\":{},\"structs\":{},\"functions\":{},\"diagnostics\":[{}],\"audit_entries\":[{}],\"audit\":{audit_summary},\"sarif\":{sarif},\"generated_rust\":\"{}\"}}",
        src.len(),
        json_str_array(&res.packets),
        json_str_array(&res.structs),
        json_str_array(&res.functions),
        diags_json.join(","),
        audit_entries_json.join(","),
        json_escape(&generated_rust),
    )
}

/// Pure-Rust universal wire-parser JSON builder (26 protocols).
pub fn parse_hex_wire_json(proto: &str, hex_input: &str) -> String {
    let trimmed_proto = proto.trim();
    if hex_input.trim().is_empty() {
        return format!(
            "{{\"ok\":false,\"proto\":\"{}\",\"error\":\"empty hex payload\"}}",
            json_escape(trimmed_proto)
        );
    }
    let bytes = match decode_hex(hex_input) {
        Ok(b) => b,
        Err(e) => {
            return format!(
                "{{\"ok\":false,\"proto\":\"{}\",\"error\":\"{}\"}}",
                json_escape(trimmed_proto),
                json_escape(e)
            );
        }
    };
    let nbytes = bytes.len();
    match parse_to_json(trimmed_proto, &bytes) {
        Ok(parsed) => format!("{{\"ok\":true,\"byte_len\":{nbytes},\"result\":{parsed}}}"),
        Err(e) => format!(
            "{{\"ok\":false,\"proto\":\"{}\",\"byte_len\":{nbytes},\"error\":\"{}\"}}",
            json_escape(trimmed_proto),
            json_escape(e)
        ),
    }
}

/// Pure-Rust linear-time Thompson NFA regex evaluator.
pub fn test_regex_json(pattern: &str, text: &str) -> String {
    match LinearRegex::compile(pattern) {
        Ok(rx) => {
            let matched = rx.fullmatch(text.as_bytes());
            format!(
                "{{\"ok\":true,\"matched\":{matched},\"pattern\":\"{}\",\"text_len\":{},\"engine\":\"Thompson NFA O(|P|*|T|)\"}}",
                json_escape(pattern),
                text.len()
            )
        }
        Err(e) => format!(
            "{{\"ok\":false,\"error\":\"{}\",\"pattern\":\"{}\",\"text_len\":{}}}",
            json_escape(e),
            json_escape(pattern),
            text.len()
        ),
    }
}

/// Returns the authoritative protocol list from `seclang_runtime::parser_api`.
pub fn protocols_json() -> String {
    let items: Vec<String> = SUPPORTED_PROTOCOLS
        .iter()
        .map(|p| format!("\"{}\"", json_escape(p)))
        .collect();
    format!("{{\"version\":\"{WIMP_VERSION}\",\"count\":{},\"protocols\":[{}]}}", items.len(), items.join(","))
}

fn dns_pkt(qname: &[u8]) -> Vec<u8> {
    let mut v = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    v.extend_from_slice(qname);
    v.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    v
}

/// Executes 16 real compiler, codegen, protocol-parser, regex, and validator tests inside Wasm.
pub fn run_selftest_json() -> String {
    let mut results: Vec<(String, bool, String)> = Vec::new();
    let mut record = |name: &str, ok: bool, detail: String| {
        results.push((name.to_string(), ok, detail));
    };

    // 1. Valid WIMP v0.3 guard + wire + unseal + sink exec
    let valid_src = "wire DnsQuery [be, cap 4096, strict] {\n  id: u16\n  repeat { len: u8 }\n}\nguard lookup(raw: ?bytes, key: !bytes) {\n  let host = raw |> parse DnsQuery |> verify Hostname\n  let _tok = unseal key because \"outbound resolver auth\"\n  sink exec \"/usr/bin/dig\" [\"-q\", host, \"-t\", \"A\"]\n}";
    let r1 = check_source(valid_src, "wimp_dns_guard.wimp");
    let ok1 = r1.is_ok()
        && r1.packets == vec!["DnsQuery"]
        && r1.functions == vec!["lookup"]
        && r1.audit.iter().any(|e| e.kind == "reveal")
        && r1.audit.iter().any(|e| e.kind == "exec");
    record("valid_wimp_dns_guard", ok1, format!("diags={} packets={} audit={}", r1.diagnostics.len(), r1.packets.len(), r1.audit.len()));

    // 2. SEC001: general trust() cast forbidden
    let r2 = check_source("fn f(x: untrusted bytes) { let y = trust(x) }", "t.wimp");
    let ok2 = r2.diagnostics.iter().any(|d| d.code == "SEC001");
    record("sec001_no_trust_cast", ok2, format!("codes={:?}", r2.diagnostics.iter().map(|d| d.code).collect::<Vec<_>>()));

    // 3. SEC002: unverified ?bytes reaching sink exec
    let r3 = check_source("guard g(raw: ?bytes) { sink exec \"/usr/bin/dig\" [\"-q\", raw] }", "t.wimp");
    let ok3 = r3.diagnostics.iter().any(|d| d.code == "SEC002");
    record("sec002_exec_taint_blocked", ok3, format!("codes={:?}", r3.diagnostics.iter().map(|d| d.code).collect::<Vec<_>>()));

    // 4. SEC002: unverified ?bytes reaching sink log
    let r4 = check_source("guard g(raw: ?bytes) { sink log raw }", "t.wimp");
    let ok4 = r4.diagnostics.iter().any(|d| d.code == "SEC002");
    record("sec002_log_taint_blocked", ok4, format!("codes={:?}", r4.diagnostics.iter().map(|d| d.code).collect::<Vec<_>>()));

    // 5. SEC003: shell exec forbidden
    let r5 = check_source("guard g() { sink exec \"/bin/sh\" [\"-c\", \"id\"] }", "t.wimp");
    let ok5 = r5.diagnostics.iter().any(|d| d.code == "SEC003");
    record("sec003_shell_exec_blocked", ok5, format!("codes={:?}", r5.diagnostics.iter().map(|d| d.code).collect::<Vec<_>>()));

    // 6. SEC010: !bytes secret reaching sink log
    let r6 = check_source("guard g(k: !bytes) { sink log k }", "t.wimp");
    let ok6 = r6.diagnostics.iter().any(|d| d.code == "SEC010");
    record("sec010_secret_leak_blocked", ok6, format!("codes={:?}", r6.diagnostics.iter().map(|d| d.code).collect::<Vec<_>>()));

    // 7. SEC019: unseal without because "..."
    let r7 = check_source("guard g(k: !bytes) { unseal k }", "t.wimp");
    let ok7 = r7.diagnostics.iter().any(|d| d.code == "SEC019");
    record("sec019_unseal_reason_required", ok7, format!("codes={:?}", r7.diagnostics.iter().map(|d| d.code).collect::<Vec<_>>()));

    // 8. SEC024: wire repeat without cap N
    let r8 = check_source("wire W [be] { repeat { a: u8 } }", "t.wsec");
    let ok8 = r8.diagnostics.iter().any(|d| d.code == "SEC024");
    record("sec024_unbounded_repeat_blocked", ok8, format!("codes={:?}", r8.diagnostics.iter().map(|d| d.code).collect::<Vec<_>>()));

    // 9. Field-by-field Rust codegen
    let wire_src = "wire DnsWireHeader [be, cap 4096, strict] {\n  id: u16\n  flags: u16\n}";
    let r9 = check_source(wire_src, "dns_wire.wsec");
    let (_, gen_lib) = emit_rust_crate_from_source(&r9, "dns_wire", wire_src);
    let ok9 = r9.is_ok()
        && gen_lib.contains("pub struct DnsWireHeader")
        && gen_lib.contains("u16::from_be_bytes")
        && gen_lib.contains("seclang_dns_validate_query");
    record("codegen_typed_rust_struct", ok9, format!("emitted_bytes={}", gen_lib.len()));

    // 10. DNS valid wire parse (`wimp.test`)
    let wimp_dns = dns_pkt(b"\x04wimp\x04test\x00");
    let p10 = parse_to_json("dns", &wimp_dns);
    let ok10 = matches!(&p10, Ok(j) if j.contains("\"name\":\"wimp.test\"") && j.contains("\"id\":4660"));
    record("dns_parse_wimp_test", ok10, p10.unwrap_or_else(|e| format!("err:{e}")));

    // 11. DNS self-loop compression pointer (0xC0 0x0C)
    let loop_pkt = dns_pkt(&[0xC0, 0x0C]);
    let p11 = parse_to_json("dns", &loop_pkt);
    record("dns_self_loop_rejected", p11.is_err(), p11.err().unwrap_or("UNEXPECTED_OK").to_string());

    // 12. DNS mid-label compression pointer spoof (03 'abc' C0 0D)
    let spoof_pkt = dns_pkt(&[0x03, b'a', b'b', b'c', 0xC0, 0x0D]);
    let p12 = parse_to_json("dns", &spoof_pkt);
    record("dns_mid_label_spoof_rejected", p12.is_err(), p12.err().unwrap_or("UNEXPECTED_OK").to_string());

    // 13. DNS header jump (0xC0 0x00) + compression bomb expansion budget
    let hdr_jump = dns_pkt(&[0xC0, 0x00]);
    let mut bomb = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    bomb.push(60);
    bomb.extend(std::iter::repeat_n(b'a', 60));
    bomb.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
    let r13a = DnsMessage::parse(&hdr_jump, CanonicalMode::CanonicalBuild, 4096, true, 128);
    let r13b = DnsMessage::parse(&bomb, CanonicalMode::CanonicalBuild, 80, true, 128);
    record(
        "dns_header_jump_and_bomb_rejected",
        r13a.is_err() && r13b.is_err(),
        format!("jump={} bomb={}", r13a.err().unwrap_or("OK"), r13b.err().unwrap_or("OK")),
    );

    // 14. HTTP/1.1 RFC 9112 smuggling, duplicate CL, non-ASCII 0xBA, Latin-1 0xB3
    let cl_te = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let dup_cl = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nabcd";
    let bad_ba = b"GET /\xba HTTP/1.1\r\nHost: a\r\n\r\n";
    let bad_b3 = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: \xb3\r\n\r\n";
    let h_ok = http1_parse_stream(cl_te, 16_384, 100, 1_048_576).is_err()
        && http1_parse_stream(dup_cl, 16_384, 100, 1_048_576).is_err()
        && http1_parse_stream(bad_ba, 16_384, 100, 1_048_576).is_err()
        && http1_parse_stream(bad_b3, 16_384, 100, 1_048_576).is_err();
    record("http1_smuggling_and_byte_attacks_rejected", h_ok, "cl_te/dup_cl/0xba/0xb3 all checked".to_string());

    // 15. ReDoS Thompson NFA linear match on (a+)+ with n=500
    let rx = LinearRegex::compile("(a+)+");
    let redos_text = format!("{}!", "a".repeat(500));
    let ok15 = match &rx {
        Ok(r) => !r.fullmatch(redos_text.as_bytes()) && r.fullmatch(b"aaaaaaaaaaaa"),
        Err(_) => false,
    };
    record("redos_thompson_nfa_linear_n500", ok15, "pattern=(a+)+ text=500x'a'+'!' -> false; 12x'a' -> true".to_string());

    // 16. Validators: Hostname option injection, ConfinedPath traversal, LogSafeText, CsvSafeCell
    let h_bad = Hostname::parse_bytes(b"-f/etc/passwd").is_err();
    let p_bad = ConfinedPath::parse("../../etc/passwd").is_err();
    let log_clean = LogSafeText::sanitize("ok\x1b[31m\r\n\u{202e}x");
    let l_ok = !log_clean.as_str().contains('\x1b')
        && !log_clean.as_str().contains('\r')
        && !log_clean.as_str().contains('\n')
        && !log_clean.as_str().contains('\u{202e}');
    let csv_clean = CsvSafeCell::sanitize(" \t=1+1");
    let c_ok = csv_clean.as_str().starts_with('\'');
    record(
        "validators_host_path_log_csv",
        h_bad && p_bad && l_ok && c_ok,
        format!("host_err={h_bad} path_err={p_bad} log_clean={l_ok} csv_quoted={c_ok}"),
    );

    let passed = results.iter().filter(|r| r.1).count();
    let total = results.len();
    let items: Vec<String> = results
        .iter()
        .map(|(n, ok, d)| {
            format!(
                "{{\"name\":\"{}\",\"ok\":{ok},\"detail\":\"{}\"}}",
                json_escape(n),
                json_escape(d)
            )
        })
        .collect();
    format!("{{\"version\":\"{WIMP_VERSION}\",\"passed\":{passed},\"total\":{total},\"results\":[{}]}}", items.join(","))
}

// ============================================================
// Raw C-ABI WebAssembly exports (zero external JS dependencies)
// ============================================================

/// Allocates `len` bytes in Wasm linear memory for passing UTF-8 input from JS.
#[no_mangle]
pub extern "C" fn wimp_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return core::ptr::NonNull::dangling().as_ptr();
    }
    if len > MAX_ALLOC_BYTES {
        return core::ptr::null_mut();
    }
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    core::mem::forget(buf);
    ptr
}

/// Frees a buffer previously allocated by `wimp_alloc(len)`.
///
/// # Safety
/// `ptr` must have been returned by `wimp_alloc(len)` with the exact same `len`
/// and must not be freed more than once.
#[no_mangle]
pub unsafe extern "C" fn wimp_free(ptr: *mut u8, len: usize) {
    if len == 0 || ptr.is_null() {
        return;
    }
    drop(Vec::from_raw_parts(ptr, 0, len));
}

/// Pointer to the UTF-8 JSON buffer produced by the most recent `wimp_*_json` call.
#[no_mangle]
pub extern "C" fn wimp_last_ptr() -> *const u8 {
    LAST_OUT.with(|cell| cell.borrow().as_ptr())
}

/// Byte length of the UTF-8 JSON buffer produced by the most recent `wimp_*_json` call.
#[no_mangle]
pub extern "C" fn wimp_last_len() -> usize {
    LAST_OUT.with(|cell| cell.borrow().len())
}

unsafe fn read_utf8_arg<'a>(ptr: *const u8, len: usize) -> Result<&'a str, &'static str> {
    if len == 0 {
        return Ok("");
    }
    if ptr.is_null() || len > MAX_ALLOC_BYTES {
        return Err("invalid input buffer pointer or size");
    }
    let bytes = slice::from_raw_parts(ptr, len);
    core::str::from_utf8(bytes).map_err(|_| "input is not valid UTF-8")
}

/// Runs the real `seclang-core` frontend + SARIF/audit + Rust codegen on UTF-8 source.
///
/// # Safety
/// `src_ptr..src_ptr+src_len` and `file_ptr..file_ptr+file_len` must be valid readable ranges.
#[no_mangle]
pub unsafe extern "C" fn wimp_compile_json(
    src_ptr: *const u8,
    src_len: usize,
    file_ptr: *const u8,
    file_len: usize,
) -> usize {
    let src = match read_utf8_arg(src_ptr, src_len) {
        Ok(s) => s,
        Err(e) => return store_json(format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(e))),
    };
    let file = match read_utf8_arg(file_ptr, file_len) {
        Ok(s) => s,
        Err(e) => return store_json(format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(e))),
    };
    store_json(compile_source_json(src, file))
}

/// Parses hex-encoded bytes using any of the 26 hardened parsers in `seclang-runtime`.
///
/// # Safety
/// `proto_ptr..proto_ptr+proto_len` and `hex_ptr..hex_ptr+hex_len` must be valid readable ranges.
#[no_mangle]
pub unsafe extern "C" fn wimp_parse_hex_json(
    proto_ptr: *const u8,
    proto_len: usize,
    hex_ptr: *const u8,
    hex_len: usize,
) -> usize {
    let proto = match read_utf8_arg(proto_ptr, proto_len) {
        Ok(s) => s,
        Err(e) => return store_json(format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(e))),
    };
    let hex_s = match read_utf8_arg(hex_ptr, hex_len) {
        Ok(s) => s,
        Err(e) => return store_json(format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(e))),
    };
    store_json(parse_hex_wire_json(proto, hex_s))
}

/// Evaluates `LinearRegex::compile(pattern).fullmatch(text)` inside Wasm.
///
/// # Safety
/// `pat_ptr..pat_ptr+pat_len` and `text_ptr..text_ptr+text_len` must be valid readable ranges.
#[no_mangle]
pub unsafe extern "C" fn wimp_test_regex_json(
    pat_ptr: *const u8,
    pat_len: usize,
    text_ptr: *const u8,
    text_len: usize,
) -> usize {
    let pat = match read_utf8_arg(pat_ptr, pat_len) {
        Ok(s) => s,
        Err(e) => return store_json(format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(e))),
    };
    let text = match read_utf8_arg(text_ptr, text_len) {
        Ok(s) => s,
        Err(e) => return store_json(format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(e))),
    };
    store_json(test_regex_json(pat, text))
}

/// Stores the authoritative JSON list of 26 supported protocols.
#[no_mangle]
pub extern "C" fn wimp_protocols_json() -> usize {
    store_json(protocols_json())
}

/// Executes the 16-case live compiler/runtime self-test suite inside Wasm.
#[no_mangle]
pub extern "C" fn wimp_run_selftest_json() -> usize {
    store_json(run_selftest_json())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_source_has_zero_phantom_output() {
        let j = compile_source_json("", "editor.wimp");
        assert!(j.contains("\"ok\":true"));
        assert!(j.contains("\"source_bytes\":0"));
        assert!(j.contains("\"packets\":[]"));
        assert!(j.contains("\"diagnostics\":[]"));
        assert!(j.contains("\"audit_entries\":[]"));
        assert!(!j.contains("ReDoS"));
    }

    #[test]
    fn deleting_verify_triggers_real_sec002() {
        let src = "wire DnsQuery [be, cap 4096, strict] {\n  id: u16\n}\nguard lookup(raw: ?bytes) {\n  let host = raw |> parse DnsQuery\n  sink exec \"/usr/bin/dig\" [\"-q\", host]\n}";
        let j = compile_source_json(src, "dig.wimp");
        assert!(j.contains("\"ok\":false"), "expected SEC002 failure, got {j}");
        assert!(j.contains("\"code\":\"SEC002\""), "expected SEC002 code, got {j}");
        assert!(j.contains("pub struct DnsQuery"));
    }

    #[test]
    fn wire_parser_and_regex_work() {
        let ok = parse_hex_wire_json("dns", "1234010000010000000000000477696d7004746573740000010001");
        assert!(ok.contains("\"ok\":true") && ok.contains("\"name\":\"wimp.test\""), "{ok}");
        let bad = parse_hex_wire_json("dns", "123401000001000000000000c00c00010001");
        assert!(bad.contains("\"ok\":false"), "{bad}");
        let rx = test_regex_json("(a+)+", &format!("{}!", "a".repeat(500)));
        assert!(rx.contains("\"matched\":false"), "{rx}");
        assert!(protocols_json().contains("\"count\":26"));
    }

    #[test]
    fn selftest_suite_passes_all_16() {
        let j = run_selftest_json();
        assert!(j.contains("\"passed\":16,\"total\":16"), "selftest failed: {j}");
    }
}
