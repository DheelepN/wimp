// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-dependency native code generator for WIMP (`seclang-core::codegen`).
//!
//! Emits readable standalone artifacts owned by the user:
//! - Rust crate (`Cargo.toml` + `src/lib.rs` with panic-safe `extern "C"` ABI)
//! - Strict C11 / C++17 header (`seclang_gen.h`, `-Wall -Wextra -Werror` clean)
//! - Immutable-bytes Python ctypes wrapper (`seclang_gen.py`)

use crate::CheckResult;

fn count_audit(res: &CheckResult, kind: &str) -> usize {
    res.audit.iter().filter(|e| e.kind == kind).count()
}

pub fn emit_rust_crate(res: &CheckResult, module_name: &str) -> (String, String) {
    let safe_name: String = module_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c.to_ascii_lowercase() } else { '_' })
        .collect();
    let cargo = format!(
        "[package]\nname = \"wimp_gen_{safe_name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\nlicense = \"MIT OR Apache-2.0\"\n\n[lib]\ncrate-type = [\"rlib\", \"cdylib\"]\n\n[profile.release]\nopt-level = 3\noverflow-checks = true\n"
    );

    let packets = res.packets.join(", ");
    let funcs = res.functions.join(", ");
    let lib = format!(
        r#"// SPDX-License-Identifier: MIT OR Apache-2.0
// Generated natively by WIMP (seclang-rs v0.2.0-alpha.1).
// User-owned output — no runtime copyleft contamination.
// Source packets: [{packets}]
// Source functions: [{funcs}]
// Audited capabilities: reveal={r}, unsafe={u}, exec={x}, ffi={f}

use std::ffi::c_void;
use std::panic::catch_unwind;
use std::slice;

/// Non-leaking secret wrapper (no Display/Debug leak by default).
pub struct Secret<T>(T);

impl<T> Secret<T> {{
    pub fn new(value: T) -> Self {{ Self(value) }}
    pub fn reveal_with_reason<R>(&self, _reason: &'static str, f: impl FnOnce(&T) -> R) -> R {{
        f(&self.0)
    }}
}}

#[repr(C)]
pub struct SecBuf {{
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}}

/// Validated RFC 1123 ASCII hostname (rejects `-f`/`@`/`+` option injection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hostname(String);

impl Hostname {{
    pub fn parse(raw: &str) -> Result<Self, &'static str> {{
        if raw.is_empty() || raw.len() > 253 {{
            return Err("invalid hostname length");
        }}
        if raw.starts_with('-') || raw.starts_with('@') || raw.starts_with('+') {{
            return Err("leading option character rejected");
        }}
        for label in raw.split('.') {{
            if label.is_empty() || label.len() > 63 {{
                return Err("invalid label length");
            }}
            if label.starts_with('-') || label.ends_with('-') {{
                return Err("label cannot start or end with '-'");
            }}
            if !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {{
                return Err("non-RFC-1123 character rejected");
            }}
        }}
        Ok(Self(raw.to_ascii_lowercase()))
    }}

    pub fn as_str(&self) -> &str {{ &self.0 }}
}}

/// Budgeted RFC 1035 DNS QNAME validator (blocks loops, header jumps, mid-label spoofs).
pub fn dns_parse_name(msg: &[u8], start: usize, expand_budget: usize) -> Result<Hostname, &'static str> {{
    if msg.len() < 12 || start < 12 || start >= msg.len() {{
        return Err("truncated DNS message");
    }}
    let mut prior = [false; 512];
    let mut pos = start;
    let mut run_start = start;
    let mut wire = 1usize;
    let mut spent = 0usize;
    let mut labels: Vec<String> = Vec::new();
    let mut jumps = 0usize;
    loop {{
        if pos >= msg.len() {{ return Err("unexpected EOF in DNS name"); }}
        let b = msg[pos];
        match b & 0xC0 {{
            0x00 => {{
                let l = (b & 0x3F) as usize;
                if pos < 512 {{ prior[pos] = true; }}
                if l == 0 {{
                    spent = spent.checked_add(1).ok_or("budget overflow")?;
                    if spent > expand_budget {{ return Err("message expansion budget exceeded"); }}
                    let joined = labels.join(".");
                    return Hostname::parse(&joined);
                }}
                wire = wire.checked_add(l + 1).ok_or("wire overflow")?;
                if wire > 255 {{ return Err("DNS name exceeds 255 wire bytes"); }}
                spent = spent.checked_add(l + 1).ok_or("budget overflow")?;
                if spent > expand_budget {{ return Err("message expansion budget exceeded"); }}
                let end = pos.checked_add(1 + l).ok_or("slice overflow")?;
                if end > msg.len() {{ return Err("truncated DNS label"); }}
                let s = core::str::from_utf8(&msg[pos + 1..end]).map_err(|_| "non-UTF8 label")?;
                labels.push(s.to_owned());
                pos = end;
            }}
            0xC0 => {{
                if pos + 1 >= msg.len() {{ return Err("truncated compression pointer"); }}
                jumps += 1;
                if jumps > 64 {{ return Err("compression pointer limit exceeded"); }}
                let off = (((b & 0x3F) as usize) << 8) | (msg[pos + 1] as usize);
                if off < 12 || off >= run_start || off >= msg.len() {{
                    return Err("invalid compression pointer target");
                }}
                if off < 512 && !prior[off] {{
                    return Err("mid-label compression pointer spoof rejected");
                }}
                run_start = off;
                pos = off;
            }}
            _ => return Err("reserved DNS label type"),
        }}
    }}
}}

/// Panic-safe C ABI validator returning a Rust-allocated UTF-8 hostname in `out`.
/// Caller MUST release `out` with `seclang_free_buf`.
#[no_mangle]
pub unsafe extern "C" fn seclang_dns_validate_query(
    ptr: *const u8,
    len: usize,
    expand_budget: usize,
    out: *mut SecBuf,
) -> i32 {{
    if ptr.is_null() || out.is_null() {{ return -1; }}
    match catch_unwind(|| {{
        let msg = slice::from_raw_parts(ptr, len);
        if msg.len() < 12 {{ return Err("short header"); }}
        let host = dns_parse_name(msg, 12, expand_budget)?;
        let mut bytes = host.0.into_bytes();
        let b = SecBuf {{ ptr: bytes.as_mut_ptr(), len: bytes.len(), cap: bytes.capacity() }};
        core::mem::forget(bytes);
        *out = b;
        Ok::<(), &'static str>(())
    }}) {{
        Ok(Ok(())) => 0,
        Ok(Err(_)) => -2,
        Err(_) => -99,
    }}
}}

#[no_mangle]
pub unsafe extern "C" fn seclang_free_buf(buf: SecBuf) {{
    if !buf.ptr.is_null() && buf.cap > 0 {{
        let _ = Vec::from_raw_parts(buf.ptr as *mut c_void as *mut u8, buf.len, buf.cap);
    }}
}}
"#,
        r = count_audit(res, "reveal"),
        u = count_audit(res, "unsafe"),
        x = count_audit(res, "exec"),
        f = count_audit(res, "ffi"),
    );
    (cargo, lib)
}

pub fn emit_c_header(res: &CheckResult, module_name: &str) -> String {
    format!(
        r#"/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Generated natively by WIMP (seclang-rs v0.2.0-alpha.1) for `{module_name}`.
 * Strict C11 and C++17 clean (-Wall -Wextra -Werror).
 * Packets: {p} | Functions: {fn_c}
 * Audited capabilities: reveal={r}, unsafe={u}, exec={x}, ffi={f}
 */
#ifndef WIMP_GEN_H
#define WIMP_GEN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {{
#endif

typedef struct SecBuf {{
    uint8_t *ptr;
    size_t len;
    size_t cap;
}} SecBuf;

/* Returns 0 valid, -1 null arg, -2 rejected malformed/hostile input, -99 trapped panic.
 * Always release successful output with seclang_free_buf(), never free(). */
int32_t seclang_dns_validate_query(
    const uint8_t *ptr,
    size_t len,
    size_t expand_budget,
    SecBuf *out
);

void seclang_free_buf(SecBuf buf);

#ifdef __cplusplus
}}
#endif

#endif /* WIMP_GEN_H */
"#,
        p = res.packets.len(),
        fn_c = res.functions.len(),
        r = count_audit(res, "reveal"),
        u = count_audit(res, "unsafe"),
        x = count_audit(res, "exec"),
        f = count_audit(res, "ffi"),
    )
}

pub fn emit_python_wrapper(res: &CheckResult, module_name: &str) -> String {
    format!(
        r#"# SPDX-License-Identifier: MIT OR Apache-2.0
"""Generated natively by WIMP (seclang-rs v0.2.0-alpha.1) for `{module_name}`.
Packets: {p} | Functions: {fn_c}
"""
from __future__ import annotations

import ctypes


class SecBuf(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("len", ctypes.c_size_t),
        ("cap", ctypes.c_size_t),
    ]


class WimpGeneratedError(ValueError):
    """Raised when hostile or malformed wire bytes are rejected."""


class WimpNative:
    def __init__(self, lib_path: str) -> None:
        self._lib = ctypes.CDLL(lib_path)
        self._lib.seclang_dns_validate_query.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.POINTER(SecBuf),
        ]
        self._lib.seclang_dns_validate_query.restype = ctypes.c_int32
        self._lib.seclang_free_buf.argtypes = [SecBuf]
        self._lib.seclang_free_buf.restype = None

    def validate_dns_query(self, raw: bytes, expand_budget: int = 4096) -> str:
        if type(raw) is not bytes:
            raise TypeError("immutable bytes required (bytearray rejected)")
        out = SecBuf()
        rc = self._lib.seclang_dns_validate_query(raw, len(raw), expand_budget, ctypes.byref(out))
        if rc != 0:
            raise WimpGeneratedError(f"rejected DNS packet (rc={{rc}})")
        try:
            return ctypes.string_at(out.ptr, out.len).decode("ascii")
        finally:
            self._lib.seclang_free_buf(out)
"#,
        p = res.packets.len(),
        fn_c = res.functions.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check_source;

    #[test]
    fn emits_rust_c_python_cleanly() {
        let res = check_source("packet P (big_endian) { a: u16 }\nfn f() { let x = 1 }", "demo.sec");
        assert!(res.is_ok());
        let (cargo, lib) = emit_rust_crate(&res, "demo-spec");
        assert!(cargo.contains("wimp_gen_demo_spec"));
        assert!(lib.contains("seclang_dns_validate_query"));
        assert!(lib.contains("seclang_free_buf"));
        let hdr = emit_c_header(&res, "demo");
        assert!(hdr.contains("#ifndef WIMP_GEN_H"));
        assert!(hdr.contains("extern \"C\""));
        let py = emit_python_wrapper(&res, "demo");
        assert!(py.contains("type(raw) is not bytes"));
    }
}
