// SPDX-License-Identifier: MIT OR Apache-2.0
// Generated natively by WIMP (wimp-rs v0.2.0-alpha.1).
// User-owned output — no runtime copyleft contamination.
// Source packets: [DnsHeader, DnsName, DnsMessage]
// Source functions: [lookup]
// Audited capabilities: reveal=0, unsafe=0, exec=1, ffi=0

use std::ffi::c_void;
use std::panic::catch_unwind;
use std::slice;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsHeader {
    pub id: u16,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl DnsHeader {
    pub fn parse(data: &[u8]) -> Result<(Self, usize), &'static str> {
        let mut off: usize = 0;
        let end = off.checked_add(2).ok_or("length overflow")?; if end > data.len() { return Err("truncated id"); }
        let id = u16::from_be_bytes([data[off + 0], data[off + 1]]);
        off = end;
        let end = off.checked_add(2).ok_or("length overflow")?; if end > data.len() { return Err("truncated qdcount"); }
        let qdcount = u16::from_be_bytes([data[off + 0], data[off + 1]]);
        off = end;
        let end = off.checked_add(2).ok_or("length overflow")?; if end > data.len() { return Err("truncated ancount"); }
        let ancount = u16::from_be_bytes([data[off + 0], data[off + 1]]);
        off = end;
        let end = off.checked_add(2).ok_or("length overflow")?; if end > data.len() { return Err("truncated nscount"); }
        let nscount = u16::from_be_bytes([data[off + 0], data[off + 1]]);
        off = end;
        let end = off.checked_add(2).ok_or("length overflow")?; if end > data.len() { return Err("truncated arcount"); }
        let arcount = u16::from_be_bytes([data[off + 0], data[off + 1]]);
        off = end;
        Ok((Self { id, qdcount, ancount, nscount, arcount }, off))
    }
}

/// Non-leaking secret wrapper (no Display/Debug leak by default).
pub struct Secret<T>(T);

impl<T> Secret<T> {
    pub fn new(value: T) -> Self { Self(value) }
    pub fn reveal_with_reason<R>(&self, _reason: &'static str, f: impl FnOnce(&T) -> R) -> R {
        f(&self.0)
    }
}

#[repr(C)]
pub struct SecBuf {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

/// Validated RFC 1123 ASCII hostname (rejects `-f`/`@`/`+` option injection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hostname(String);

impl Hostname {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        if raw.is_empty() || raw.len() > 253 {
            return Err("invalid hostname length");
        }
        if raw.starts_with('-') || raw.starts_with('@') || raw.starts_with('+') {
            return Err("leading option character rejected");
        }
        for label in raw.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err("invalid label length");
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err("label cannot start or end with '-'");
            }
            if !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err("non-RFC-1123 character rejected");
            }
        }
        Ok(Self(raw.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str { &self.0 }
}

/// Budgeted RFC 1035 DNS QNAME validator (blocks loops, header jumps, mid-label spoofs).
pub fn dns_parse_name(msg: &[u8], start: usize, expand_budget: usize) -> Result<Hostname, &'static str> {
    if msg.len() < 12 || start < 12 || start >= msg.len() {
        return Err("truncated DNS message");
    }
    let mut prior = [false; 512];
    let mut pos = start;
    let mut run_start = start;
    let mut wire = 1usize;
    let mut spent = 0usize;
    let mut labels: Vec<String> = Vec::new();
    let mut jumps = 0usize;
    loop {
        if pos >= msg.len() { return Err("unexpected EOF in DNS name"); }
        let b = msg[pos];
        match b & 0xC0 {
            0x00 => {
                let l = (b & 0x3F) as usize;
                if pos < 512 { prior[pos] = true; }
                if l == 0 {
                    spent = spent.checked_add(1).ok_or("budget overflow")?;
                    if spent > expand_budget { return Err("message expansion budget exceeded"); }
                    let joined = labels.join(".");
                    return Hostname::parse(&joined);
                }
                wire = wire.checked_add(l + 1).ok_or("wire overflow")?;
                if wire > 255 { return Err("DNS name exceeds 255 wire bytes"); }
                spent = spent.checked_add(l + 1).ok_or("budget overflow")?;
                if spent > expand_budget { return Err("message expansion budget exceeded"); }
                let end = pos.checked_add(1 + l).ok_or("slice overflow")?;
                if end > msg.len() { return Err("truncated DNS label"); }
                let s = core::str::from_utf8(&msg[pos + 1..end]).map_err(|_| "non-UTF8 label")?;
                labels.push(s.to_owned());
                pos = end;
            }
            0xC0 => {
                if pos + 1 >= msg.len() { return Err("truncated compression pointer"); }
                jumps += 1;
                if jumps > 64 { return Err("compression pointer limit exceeded"); }
                let off = (((b & 0x3F) as usize) << 8) | (msg[pos + 1] as usize);
                if off < 12 || off >= run_start || off >= msg.len() {
                    return Err("invalid compression pointer target");
                }
                if off < 512 && !prior[off] {
                    return Err("mid-label compression pointer spoof rejected");
                }
                run_start = off;
                pos = off;
            }
            _ => return Err("reserved DNS label type"),
        }
    }
}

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
) -> i32 {
    if ptr.is_null() || out.is_null() { return -1; }
    match catch_unwind(|| {
        let msg = slice::from_raw_parts(ptr, len);
        if msg.len() < 12 { return Err("short header"); }
        let host = dns_parse_name(msg, 12, expand_budget)?;
        let mut bytes = host.0.into_bytes();
        let b = SecBuf { ptr: bytes.as_mut_ptr(), len: bytes.len(), cap: bytes.capacity() };
        core::mem::forget(bytes);
        *out = b;
        Ok::<(), &'static str>(())
    }) {
        Ok(Ok(())) => 0,
        Ok(Err(_)) => -2,
        Err(_) => -99,
    }
}

/// # Safety
/// `buf` must originate from this library and be freed at most once.
#[no_mangle]
pub unsafe extern "C" fn wimp_free_buf(buf: SecBuf) {
    if !buf.ptr.is_null() && buf.cap > 0 {
        let _ = Vec::from_raw_parts(buf.ptr as *mut c_void as *mut u8, buf.len, buf.cap);
    }
}
