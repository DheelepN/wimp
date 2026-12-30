// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-dependency native IR-driven code generator for WIMP (`wimp-core::codegen`).
//!
//! Emits field-by-field typed Rust parsers directly from lowered [`IrProgram`] layouts
//! (no token scraping!) alongside `Secret<T>`, `Hostname`, `dns_parse_name`, and
//! panic-safe `extern "C"` ABI.

use crate::ast::Endianness;
use crate::ir::{IrLayout, IrProgram};
use crate::{compile_to_ir_lossy, CheckResult};

fn emit_layout_structs_from_ir(layouts: &[IrLayout]) -> String {
    let mut out = String::new();
    for l in layouts {
        let scalar_fields: Vec<_> = l
            .fields
            .iter()
            .filter(|f| {
                !f.is_array
                    && matches!(
                        f.type_name.as_str(),
                        "u8" | "u16"
                            | "u32"
                            | "u64"
                            | "i8"
                            | "i16"
                            | "i32"
                            | "i64"
                            | "be16"
                            | "be32"
                            | "be64"
                            | "le16"
                            | "le32"
                            | "le64"
                    )
            })
            .collect();
        if scalar_fields.is_empty() {
            continue;
        }
        let little_endian = l.endian == Endianness::Little;
        let endian_label = match l.endian {
            Endianness::Big => "big",
            Endianness::Little => "little",
            Endianness::Unspecified => "unspecified",
        };
        let budget_comment = match l.expand_budget {
            Some(b) => format!(" | budget={b}"),
            None => String::new(),
        };
        out.push_str(&format!(
            "// Layout `{}`: mode={} | endian={endian_label}{budget_comment}\n",
            l.name,
            l.mode.as_str()
        ));
        out.push_str(&format!(
            "#[derive(Debug, Clone, PartialEq, Eq)]\npub struct {} {{\n",
            l.name
        ));
        for f in &scalar_fields {
            let rust_ty = match f.type_name.as_str() {
                "be16" | "le16" => "u16",
                "be32" | "le32" => "u32",
                "be64" | "le64" => "u64",
                other => other,
            };
            out.push_str(&format!("    pub {}: {rust_ty},\n", f.name));
        }
        out.push_str("}\n\n");
        out.push_str(&format!(
            "impl {} {{\n    pub fn parse(data: &[u8]) -> Result<(Self, usize), &'static str> {{\n        let mut off: usize = 0;\n",
            l.name
        ));
        for f in &scalar_fields {
            let (rust_ty, width, is_le) = match f.type_name.as_str() {
                "u8" => ("u8", 1usize, little_endian),
                "i8" => ("i8", 1usize, little_endian),
                "u16" => ("u16", 2usize, little_endian),
                "i16" => ("i16", 2usize, little_endian),
                "be16" => ("u16", 2usize, false),
                "le16" => ("u16", 2usize, true),
                "u32" => ("u32", 4usize, little_endian),
                "i32" => ("i32", 4usize, little_endian),
                "be32" => ("u32", 4usize, false),
                "le32" => ("u32", 4usize, true),
                "u64" => ("u64", 8usize, little_endian),
                "i64" => ("i64", 8usize, little_endian),
                "be64" => ("u64", 8usize, false),
                "le64" => ("u64", 8usize, true),
                _ => continue,
            };
            let end_expr = format!(
                "let end = off.checked_add({width}).ok_or(\"length overflow\")?; if end > data.len() {{ return Err(\"truncated {}\"); }}",
                f.name
            );
            let read_expr = if width == 1 {
                format!("data[off] as {rust_ty}")
            } else {
                let fn_nm = if is_le { "from_le_bytes" } else { "from_be_bytes" };
                let arr: Vec<String> = (0..width).map(|k| format!("data[off + {k}]")).collect();
                format!("{rust_ty}::{fn_nm}([{}])", arr.join(", "))
            };
            out.push_str(&format!(
                "        {end_expr}\n        let {} = {read_expr};\n        off = end;\n",
                f.name
            ));
        }
        let field_names: Vec<&str> = scalar_fields.iter().map(|f| f.name.as_str()).collect();
        out.push_str(&format!(
            "        Ok((Self {{ {} }}, off))\n    }}\n}}\n\n",
            field_names.join(", ")
        ));
    }
    out
}

fn count_audit(res: &CheckResult, kind: &str) -> usize {
    res.audit.iter().filter(|e| e.kind == kind).count()
}

pub fn emit_rust_crate(res: &CheckResult, module_name: &str) -> (String, String) {
    emit_rust_crate_inner(res, module_name, &[])
}

pub fn emit_rust_crate_from_ir(ir: &IrProgram, module_name: &str) -> (String, String) {
    let res = ir.to_check_result();
    emit_rust_crate_inner(&res, module_name, &ir.layouts)
}

pub fn emit_rust_crate_from_source(
    res: &CheckResult,
    module_name: &str,
    src: &str,
) -> (String, String) {
    let ir = compile_to_ir_lossy(src, module_name, None);
    emit_rust_crate_inner(res, module_name, &ir.layouts)
}

fn emit_rust_crate_inner(
    res: &CheckResult,
    module_name: &str,
    layouts: &[IrLayout],
) -> (String, String) {
    let safe_name: String = module_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let cargo = format!(
        "[package]\nname = \"wimp_gen_{safe_name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\nlicense = \"MIT OR Apache-2.0\"\n\n[lib]\ncrate-type = [\"rlib\", \"cdylib\"]\n\n[profile.release]\nopt-level = 3\noverflow-checks = true\n"
    );

    let packets = res.packets.join(", ");
    let funcs = res.functions.join(", ");
    let generated_layouts = emit_layout_structs_from_ir(layouts);
    let lib = format!(
        r#"// SPDX-License-Identifier: MIT OR Apache-2.0
// Generated natively by WIMP (wimp-rs v0.3.0-alpha.1) from typed AST/IR.
// Source: https://github.com/DheelepN/wimp (MIT OR Apache-2.0)
// User-owned output — no runtime copyleft contamination.
// Source packets: [{packets}]
// Source functions: [{funcs}]
// Audited capabilities: reveal={r}, unsafe={u}, exec={x}, ffi={f}

use std::ffi::c_void;
use std::panic::catch_unwind;
use std::slice;

{generated_layouts}/// Non-leaking secret wrapper (no Display/Debug leak by default).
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
/// Caller MUST release `out` with `wimp_free_buf`.
///
/// # Safety
/// `ptr` must be valid for `len` bytes and `out` writable or null.
#[no_mangle]
pub unsafe extern "C" fn wimp_dns_validate_query(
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

/// # Safety
/// `buf` must originate from this library and be freed at most once.
#[no_mangle]
pub unsafe extern "C" fn wimp_free_buf(buf: SecBuf) {{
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

pub fn emit_c_header_from_ir(ir: &IrProgram, module_name: &str) -> String {
    emit_c_header(&ir.to_check_result(), module_name)
}

pub fn emit_c_header(res: &CheckResult, module_name: &str) -> String {
    format!(
        r#"/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Generated natively by WIMP (wimp-rs v0.3.0-alpha.1) for `{module_name}`.
 * Source: https://github.com/DheelepN/wimp (MIT OR Apache-2.0)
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

int32_t wimp_dns_validate_query(
    const uint8_t *ptr,
    size_t len,
    size_t expand_budget,
    SecBuf *out
);

void wimp_free_buf(SecBuf buf);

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

pub fn emit_python_wrapper_from_ir(ir: &IrProgram, module_name: &str) -> String {
    emit_python_wrapper(&ir.to_check_result(), module_name)
}

pub fn emit_python_wrapper(res: &CheckResult, module_name: &str) -> String {
    format!(
        r#"# SPDX-License-Identifier: MIT OR Apache-2.0
"""Generated natively by WIMP (wimp-rs v0.3.0-alpha.1) for `{module_name}`.
Source: https://github.com/DheelepN/wimp (MIT OR Apache-2.0)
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
        self._lib.wimp_dns_validate_query.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.POINTER(SecBuf),
        ]
        self._lib.wimp_dns_validate_query.restype = ctypes.c_int32
        self._lib.wimp_free_buf.argtypes = [SecBuf]
        self._lib.wimp_free_buf.restype = None

    def validate_dns_query(self, raw: bytes, expand_budget: int = 4096) -> str:
        if type(raw) is not bytes:
            raise TypeError("immutable bytes required (bytearray rejected)")
        out = SecBuf()
        rc = self._lib.wimp_dns_validate_query(raw, len(raw), expand_budget, ctypes.byref(out))
        if rc != 0:
            raise WimpGeneratedError(f"rejected DNS packet (rc={{rc}})")
        try:
            return ctypes.string_at(out.ptr, out.len).decode("ascii")
        finally:
            self._lib.wimp_free_buf(out)
"#,
        p = res.packets.len(),
        fn_c = res.functions.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{check_source, compile_to_ir};

    #[test]
    fn emits_field_by_field_rust_struct_and_parser_from_ir() {
        let src = "wire DnsHdr [be, cap 4096, strict] {\n  id: u16\n  flags: u16\n  tag: u8\n  big: be64\n}\nguard f() { let x = 1 }";
        let ir = compile_to_ir(src, "hdr.wsec").expect("valid IR");
        assert_eq!(ir.layouts.len(), 1);
        assert_eq!(ir.layouts[0].expand_budget, Some(4096));
        assert_eq!(ir.layouts[0].endian, Endianness::Big);
        let (cargo, lib) = emit_rust_crate_from_ir(&ir, "hdr-spec");
        assert!(cargo.contains("wimp_gen_hdr_spec"));
        assert!(lib.contains("mode=strict | endian=big | budget=4096"));
        assert!(lib.contains("pub struct DnsHdr"));
        assert!(lib.contains("pub id: u16"));
        assert!(lib.contains("pub big: u64"));
        assert!(lib.contains("u16::from_be_bytes"));
        assert!(lib.contains("u64::from_be_bytes"));
        assert!(lib.contains("checked_add(2)"));
        let res = check_source(src, "hdr.wsec");
        assert!(emit_c_header(&res, "hdr").contains("#ifndef WIMP_GEN_H"));
        assert!(emit_python_wrapper(&res, "hdr").contains("type(raw) is not bytes"));
    }
}
