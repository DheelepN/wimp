// SPDX-License-Identifier: MIT OR Apache-2.0
//! Extended zero-dependency boundary validators (`wimp_runtime::validators_ext`):
//! - `StrictJson`: RFC 8259 strict parser rejecting duplicate keys, lone surrogates,
//!   control chars, trailing bytes, NaN/Infinity, leading zeros, depth/item bombs.
//! - `SafeUrl`: SSRF-hardened http/https URL validator rejecting userinfo `@`,
//!   backslashes, control chars, private/loopback/link-local/IMDS/CGNAT/multicast
//!   IPv4 & IPv6 literals, IPv4-mapped IPv6, and octal/hex/decimal/short IP tricks.
//! - `PublicIpAddr`: canonical public IPv4/IPv6 validator (no obfuscation, no zone ID).
//! - `IpAddr`: canonical IPv4/IPv6 validator allowing private ranges (no obfuscation, no zone ID).
//! - `Cidr`: canonical masked IPv4/IPv6 CIDR prefix validator + `contains(&IpAddr)` helper.
//! - `StrictUtf8`: rejects invalid UTF-8, NUL, ANSI ESC, control chars, and bidi marks.
//! - `EmailAddr`: strict non-injectable address validator (no CRLF, quotes, multi-`@`).

use std::collections::HashSet;
use std::panic::catch_unwind;
use std::slice;

use crate::SecBuf;

pub const EXT_VALIDATORS: &[&str] = &[
    "strict_json",
    "safe_url",
    "strict_utf8",
    "email_addr",
    "public_ip",
    "ip_addr",
    "cidr",
];

// ============================================================
// 1. StrictJson (no dup keys, no lone surrogates, bounded depth/items)
// ============================================================

pub struct StrictJson {
    pub bytes_len: usize,
    pub max_depth_seen: usize,
    pub items_seen: usize,
}

struct JsonParser<'a> {
    src: &'a [u8],
    pos: usize,
    max_depth: usize,
    max_items: usize,
    max_depth_seen: usize,
    items: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn count_item(&mut self) -> Result<(), &'static str> {
        self.items = self.items.saturating_add(1);
        if self.items > self.max_items {
            return Err("JSON item count exceeds budget");
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<(), &'static str> {
        self.skip_ws();
        if depth > self.max_depth {
            return Err("JSON nesting depth exceeds budget");
        }
        if depth > self.max_depth_seen {
            self.max_depth_seen = depth;
        }
        self.count_item()?;
        let b = *self.src.get(self.pos).ok_or("unexpected EOF in JSON")?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => {
                let _ = self.parse_string()?;
                Ok(())
            }
            b't' => self.expect_lit(b"true"),
            b'f' => self.expect_lit(b"false"),
            b'n' => self.expect_lit(b"null"),
            b'-' | b'0'..=b'9' => self.parse_number(),
            b'N' | b'I' => Err("JSON NaN/Infinity forbidden"),
            _ => Err("invalid JSON token"),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), &'static str> {
        if self.src.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err("invalid JSON literal")
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        if self.pos + 4 > self.src.len() {
            return Err("truncated JSON unicode escape");
        }
        let mut val: u16 = 0;
        for i in 0..4 {
            let d = match self.src[self.pos + i] {
                b'0'..=b'9' => (self.src[self.pos + i] - b'0') as u16,
                b'a'..=b'f' => (self.src[self.pos + i] - b'a' + 10) as u16,
                b'A'..=b'F' => (self.src[self.pos + i] - b'A' + 10) as u16,
                _ => return Err("invalid hex digit in JSON escape"),
            };
            val = (val << 4) | d;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.src.get(self.pos) != Some(&b'"') {
            return Err("expected JSON string");
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err("unescaped control character in JSON string");
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.src.get(self.pos).ok_or("truncated JSON escape")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let u = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&u) {
                            // High surrogate must be followed immediately by \uDC00..\uDFFF
                            if self.src.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err("lone UTF-16 high surrogate in JSON");
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid UTF-16 low surrogate in JSON");
                            }
                            let cp = 0x10000 + (((u as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(cp).ok_or("invalid Unicode scalar")?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&u) {
                            return Err("lone UTF-16 low surrogate in JSON");
                        } else if u == 0 {
                            return Err("NUL escape forbidden in strict JSON");
                        } else {
                            let ch = char::from_u32(u as u32).ok_or("invalid Unicode scalar")?;
                            out.push(ch);
                        }
                    }
                    _ => return Err("invalid JSON escape sequence"),
                }
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                // Multi-byte UTF-8 already validated by caller via str::from_utf8; decode at most 4 bytes (O(1))
                let end = (self.pos + 4).min(self.src.len());
                let ch = core::str::from_utf8(&self.src[self.pos..end])
                    .ok()
                    .and_then(|s| s.chars().next())
                    .or_else(|| {
                        let s2 = core::str::from_utf8(&self.src[self.pos..]).ok()?;
                        s2.chars().next()
                    })
                    .ok_or("invalid UTF-8 in JSON")?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string")
    }

    fn parse_number(&mut self) -> Result<(), &'static str> {
        let start = self.pos;
        if self.src.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        match self.src.get(self.pos) {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.src.get(self.pos), Some(b'0'..=b'9')) {
                    return Err("leading zero forbidden in strict JSON number");
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.src.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number"),
        }
        if self.src.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !matches!(self.src.get(self.pos), Some(b'0'..=b'9')) {
                return Err("missing fractional digits in JSON number");
            }
            while matches!(self.src.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.src.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.src.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.src.get(self.pos), Some(b'0'..=b'9')) {
                return Err("missing exponent digits in JSON number");
            }
            while matches!(self.src.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if self.pos - start > 64 || self.pos == digit_start {
            return Err("JSON number exceeds strict length cap (64 chars)");
        }
        Ok(())
    }

    fn parse_object(&mut self, depth: usize) -> Result<(), &'static str> {
        self.pos += 1; // '{'
        self.skip_ws();
        if self.src.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(());
        }
        let mut keys: HashSet<String> = HashSet::new();
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if !keys.insert(key) {
                return Err("duplicate object key forbidden in strict JSON");
            }
            self.skip_ws();
            if self.src.get(self.pos) != Some(&b':') {
                return Err("expected ':' in JSON object");
            }
            self.pos += 1;
            self.parse_value(depth)?;
            self.skip_ws();
            match self.src.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err("expected ',' or '}' in JSON object"),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<(), &'static str> {
        self.pos += 1; // '['
        self.skip_ws();
        if self.src.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.parse_value(depth)?;
            self.skip_ws();
            match self.src.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err("expected ',' or ']' in JSON array"),
            }
        }
    }
}

impl StrictJson {
    pub fn parse(input: &[u8], max_depth: usize, max_items: usize) -> Result<Self, &'static str> {
        if input.len() > 1_048_576 {
            return Err("JSON exceeds 1 MiB cap");
        }
        if input.starts_with(&[0xEF, 0xBB, 0xBF]) {
            return Err("UTF-8 BOM forbidden in strict JSON");
        }
        core::str::from_utf8(input).map_err(|_| "invalid UTF-8 in JSON")?;
        let mut p = JsonParser {
            src: input,
            pos: 0,
            max_depth,
            max_items,
            max_depth_seen: 0,
            items: 0,
        };
        p.parse_value(0)?;
        p.skip_ws();
        if p.pos != input.len() {
            return Err("trailing bytes after JSON value");
        }
        Ok(Self {
            bytes_len: input.len(),
            max_depth_seen: p.max_depth_seen,
            items_seen: p.items,
        })
    }
}

// ============================================================
// 2. PublicIpAddr + IP obfuscation detector
// ============================================================

fn is_disallowed_ipv4(o: [u8; 4]) -> bool {
    let [a, b, _, _] = o;
    a == 0 // 0.0.0.0/8 unspecified
        || a == 10 // 10.0.0.0/8 RFC 1918
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 CGNAT
        || a == 127 // 127.0.0.0/8 loopback
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local & cloud IMDS
        || (a == 172 && (16..=31).contains(&b)) // 172.16.0.0/12 RFC 1918
        || (a == 192 && b == 0 && (o[2] == 0 || o[2] == 2)) // IETF / TEST-NET-1
        || (a == 192 && b == 168) // 192.168.0.0/16 RFC 1918
        || (a == 198 && (b == 18 || b == 19)) // benchmarking
        || (a == 198 && b == 51 && o[2] == 100) // TEST-NET-2
        || (a == 203 && b == 0 && o[2] == 113) // TEST-NET-3
        || a >= 224 // multicast + reserved + broadcast
}

fn is_disallowed_ipv6(ip: &std::net::Ipv6Addr) -> bool {
    let segs = ip.segments();
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_disallowed_ipv4(v4.octets());
    }
    // Strict IANA Global Unicast allowlist (2000::/3), excluding special-purpose prefixes.
    let not_global_unicast = (segs[0] & 0xe000) != 0x2000;
    let is_special_2001 = segs[0] == 0x2001
        && (segs[1] == 0x0db8 // docs
            || segs[1] == 0x0000 // Teredo
            || (segs[1] == 0x0002 && segs[2] == 0) // benchmarking
            || (segs[1] & 0xfff0) == 0x0010); // ORCHIDv1 2001:10::/28
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || not_global_unicast // covers ::/96 compat, NAT64 64:ff9b::/32, discard 100::/64, ULA, link-local, unallocated
        || is_special_2001
        || segs[0] == 0x2002 // 2002::/16 6to4
}

fn looks_like_obfuscated_ip(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    // Single integer / hex / octal IPv4 like 2130706433 or 0x7f000001 or 0177.0.0.1 or 127.1
    let parts: Vec<&str> = host.split('.').collect();
    let all_num_like = parts.iter().all(|p| {
        !p.is_empty()
            && (p.bytes().all(|c| c.is_ascii_digit())
                || p.starts_with("0x")
                || p.starts_with("0X"))
    });
    if all_num_like {
        if parts.len() != 4 {
            return true; // 127.1, 2130706433, 0x7f000001
        }
        for p in &parts {
            if p.starts_with("0x") || p.starts_with("0X") || (p.len() > 1 && p.starts_with('0')) {
                return true; // hex or octal octet!
            }
        }
    }
    false
}

pub struct PublicIpAddr(pub String);

impl PublicIpAddr {
    pub fn parse(input: &str) -> Result<Self, &'static str> {
        if input.is_empty() || input.len() > 64 {
            return Err("invalid IP length");
        }
        if input.contains('%') || input.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err("zone ID or control char forbidden in IP");
        }
        if looks_like_obfuscated_ip(input) {
            return Err("obfuscated numeric/octal/hex/short IPv4 forbidden");
        }
        if let Ok(v4) = input.parse::<std::net::Ipv4Addr>() {
            if is_disallowed_ipv4(v4.octets()) {
                return Err("non-public IPv4 address blocked");
            }
            return Ok(Self(v4.to_string()));
        }
        if let Ok(v6) = input.parse::<std::net::Ipv6Addr>() {
            if is_disallowed_ipv6(&v6) {
                return Err("non-public IPv6 address blocked");
            }
            return Ok(Self(v6.to_string()));
        }
        Err("not a canonical public IPv4/IPv6 address")
    }
}

/// Canonical IPv4/IPv6 address (allows private/loopback for explicit allowlist/firewall rules;
/// still rejects obfuscated octal/hex/decimal/short IPv4, zone IDs, whitespace, and control chars).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpAddr {
    V4(std::net::Ipv4Addr),
    V6(std::net::Ipv6Addr),
}

impl IpAddr {
    pub fn parse(input: &str) -> Result<Self, &'static str> {
        if input.is_empty() || input.len() > 64 {
            return Err("invalid IP length");
        }
        if input.contains('%') || input.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err("zone ID or control char forbidden in IpAddr");
        }
        if looks_like_obfuscated_ip(input) {
            return Err("obfuscated numeric/octal/hex/short IPv4 forbidden");
        }
        if let Ok(v4) = input.parse::<std::net::Ipv4Addr>() {
            return Ok(Self::V4(v4));
        }
        if let Ok(v6) = input.parse::<std::net::Ipv6Addr>() {
            return Ok(Self::V6(v6));
        }
        Err("not a canonical IPv4/IPv6 address")
    }

    pub fn canonical_string(&self) -> String {
        match self {
            Self::V4(v4) => v4.to_string(),
            Self::V6(v6) => v6.to_string(),
        }
    }
}

/// Canonical masked IPv4/IPv6 CIDR prefix (rejects host bits set, leading zeros in prefix len,
/// obfuscated IPs, zone IDs, and out-of-range prefix lengths).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cidr {
    pub network: IpAddr,
    pub prefix_len: u8,
}

fn parse_prefix_len(s: &str, max_bits: u8) -> Result<u8, &'static str> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("CIDR prefix length must be ASCII digits");
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err("leading zero forbidden in CIDR prefix length");
    }
    let val: u8 = s.parse().map_err(|_| "CIDR prefix length out of range")?;
    if val > max_bits {
        return Err("CIDR prefix length exceeds address width");
    }
    Ok(val)
}

fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    }
}

fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        !0u128 << (128 - prefix)
    }
}

impl Cidr {
    pub fn parse(input: &str) -> Result<Self, &'static str> {
        if input.is_empty() || input.len() > 68 {
            return Err("invalid CIDR length");
        }
        if input.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err("whitespace or control char forbidden in CIDR");
        }
        let (ip_s, pfx_s) = input.split_once('/').ok_or("CIDR requires '/' prefix")?;
        if pfx_s.contains('/') {
            return Err("multiple '/' forbidden in CIDR");
        }
        let network = IpAddr::parse(ip_s)?;
        match &network {
            IpAddr::V4(v4) => {
                let pfx = parse_prefix_len(pfx_s, 32)?;
                let bits = u32::from(*v4);
                if (bits & mask_v4(pfx)) != bits {
                    return Err("non-canonical CIDR: host bits must be zero");
                }
                Ok(Self { network, prefix_len: pfx })
            }
            IpAddr::V6(v6) => {
                let pfx = parse_prefix_len(pfx_s, 128)?;
                let bits = u128::from(*v6);
                if (bits & mask_v6(pfx)) != bits {
                    return Err("non-canonical CIDR: host bits must be zero");
                }
                Ok(Self { network, prefix_len: pfx })
            }
        }
    }

    pub fn contains(&self, addr: &IpAddr) -> bool {
        match (&self.network, addr) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let m = mask_v4(self.prefix_len);
                (u32::from(*net) & m) == (u32::from(*ip) & m)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let m = mask_v6(self.prefix_len);
                (u128::from(*net) & m) == (u128::from(*ip) & m)
            }
            _ => false,
        }
    }

    pub fn canonical_string(&self) -> String {
        format!("{}/{}", self.network.canonical_string(), self.prefix_len)
    }
}

// ============================================================
// 3. SafeUrl (SSRF-hardened http/https URL validator)
// ============================================================

pub struct SafeUrl {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
}

impl SafeUrl {
    pub fn parse(input: &str) -> Result<Self, &'static str> {
        if input.is_empty() || input.len() > 2048 {
            return Err("URL empty or exceeds 2048 bytes");
        }
        if input.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
            return Err("whitespace, control char, or backslash forbidden in SafeUrl");
        }
        if input.contains('#') {
            return Err("fragment forbidden in outbound SafeUrl");
        }
        let (scheme, rest) = input.split_once("://").ok_or("SafeUrl requires scheme://")?;
        let scheme_lc = scheme.to_ascii_lowercase();
        if scheme_lc != "http" && scheme_lc != "https" {
            return Err("only http:// and https:// schemes allowed");
        }
        let (authority, path) = match rest.find(['/', '?']) {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if authority.is_empty() {
            return Err("URL missing host");
        }
        if authority.contains('@') {
            return Err("userinfo '@' forbidden in SafeUrl (SSRF confusion)");
        }
        let (host_raw, port_opt) = if let Some(after_br) = authority.strip_prefix('[') {
            let (v6, tail) = after_br.split_once(']').ok_or("unclosed IPv6 bracket in URL")?;
            let port = if tail.is_empty() {
                None
            } else if let Some(p_s) = tail.strip_prefix(':') {
                let p: u16 = p_s.parse().map_err(|_| "invalid URL port")?;
                if p == 0 {
                    return Err("port 0 forbidden");
                }
                Some(p)
            } else {
                return Err("invalid trailing characters after IPv6 host");
            };
            // Must be canonical public IPv6
            let checked = PublicIpAddr::parse(v6)?;
            return Ok(Self {
                scheme: scheme_lc,
                host: format!("[{}]", checked.0),
                port,
                path: path.to_string(),
            });
        } else if let Some((h, p_s)) = authority.rsplit_once(':') {
            let p: u16 = p_s.parse().map_err(|_| "invalid URL port")?;
            if p == 0 {
                return Err("port 0 forbidden");
            }
            (h, Some(p))
        } else {
            (authority, None)
        };

        let host_lc = host_raw.to_ascii_lowercase();
        let host_no_dot = host_lc.strip_suffix('.').unwrap_or(&host_lc);
        if host_lc.is_empty() || host_lc.contains('%') || host_no_dot.is_empty() {
            return Err("invalid URL host");
        }
        if host_no_dot == "localhost"
            || host_no_dot.ends_with(".localhost")
            || host_no_dot.ends_with(".local")
            || host_no_dot.ends_with(".internal")
        {
            return Err("internal/localhost domain blocked (SSRF)");
        }
        if looks_like_obfuscated_ip(host_no_dot) {
            return Err("obfuscated numeric/octal/hex/short IPv4 blocked (SSRF)");
        }
        if let Ok(v4) = host_no_dot.parse::<std::net::Ipv4Addr>() {
            if is_disallowed_ipv4(v4.octets()) {
                return Err("non-public IPv4 address blocked (SSRF)");
            }
            if host_lc.ends_with('.') {
                return Err("trailing dot forbidden on IPv4 literal (SSRF)");
            }
        } else {
            // Validate as strict DNS hostname
            crate::Hostname::parse_bytes(host_lc.as_bytes())?;
        }

        Ok(Self {
            scheme: scheme_lc,
            host: host_lc,
            port: port_opt,
            path: path.to_string(),
        })
    }
}

// ============================================================
// 4. StrictUtf8 (no invalid UTF-8, NUL, C0/ESC, bidi overrides)
// ============================================================

fn is_bidi_or_bad_ctrl(c: char) -> bool {
    let code = c as u32;
    (code < 0x20 && !matches!(c, '\t' | '\n' | '\r'))
        || code == 0x7f
        || (0x202A..=0x202E).contains(&code)
        || (0x2066..=0x2069).contains(&code)
        || matches!(code, 0x200E | 0x200F | 0x061C | 0xFEFF)
}

pub struct StrictUtf8 {
    pub chars_len: usize,
    pub bytes_len: usize,
}

impl StrictUtf8 {
    pub fn parse(input: &[u8]) -> Result<Self, &'static str> {
        if input.len() > 1_048_576 {
            return Err("StrictUtf8 exceeds 1 MiB cap");
        }
        let s = core::str::from_utf8(input).map_err(|_| "invalid UTF-8 byte sequence")?;
        for c in s.chars() {
            if is_bidi_or_bad_ctrl(c) {
                return Err("control, ANSI ESC, BOM, or bidi mark forbidden in StrictUtf8");
            }
        }
        Ok(Self {
            chars_len: s.chars().count(),
            bytes_len: input.len(),
        })
    }
}

// ============================================================
// 5. EmailAddr (no CRLF, quotes, spaces, multiple @, shell meta)
// ============================================================

pub struct EmailAddr(pub String);

impl EmailAddr {
    pub fn parse(input: &str) -> Result<Self, &'static str> {
        if input.is_empty() || input.len() > 254 {
            return Err("email length must be 1..=254 bytes");
        }
        if input.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err("control/non-ASCII/whitespace forbidden in EmailAddr");
        }
        let (local, domain) = input.split_once('@').ok_or("email missing '@'")?;
        if domain.contains('@') {
            return Err("multiple '@' forbidden in EmailAddr");
        }
        if local.is_empty() || local.len() > 64 {
            return Err("email local part must be 1..=64 bytes");
        }
        if local.starts_with('.') || local.ends_with('.') || local.starts_with('-') || local.contains("..") {
            return Err("invalid dot or leading '-' placement in email local part");
        }
        if !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
        {
            return Err("disallowed character in email local part");
        }
        let dom = crate::Hostname::parse_bytes(domain.as_bytes())?;
        if !dom.as_str().contains('.') {
            return Err("email domain must contain at least one dot");
        }
        Ok(Self(format!("{local}@{}", dom.as_str().to_ascii_lowercase())))
    }
}

// ============================================================
// 6. Dispatch + panic-safe C ABI (`wimp_validate_ext_json`)
// ============================================================

pub fn validate_ext_to_json(kind: &str, data: &[u8]) -> Result<String, &'static str> {
    match kind.to_ascii_lowercase().as_str() {
        "strict_json" | "json" => {
            let j = StrictJson::parse(data, 32, 4096)?;
            Ok(format!(
                "{{\"validator\":\"strict_json\",\"status\":\"ok\",\"bytes\":{},\"max_depth\":{},\"items\":{}}}",
                j.bytes_len, j.max_depth_seen, j.items_seen
            ))
        }
        "safe_url" | "url" => {
            let s = core::str::from_utf8(data).map_err(|_| "invalid UTF-8 in URL")?;
            let u = SafeUrl::parse(s)?;
            Ok(format!(
                "{{\"validator\":\"safe_url\",\"status\":\"ok\",\"scheme\":\"{}\",\"host\":\"{}\",\"port\":{}}}",
                u.scheme,
                u.host,
                u.port.map(|p| p.to_string()).unwrap_or_else(|| "null".into())
            ))
        }
        "strict_utf8" | "utf8" => {
            let u = StrictUtf8::parse(data)?;
            Ok(format!(
                "{{\"validator\":\"strict_utf8\",\"status\":\"ok\",\"bytes\":{},\"chars\":{}}}",
                u.bytes_len, u.chars_len
            ))
        }
        "email_addr" | "email" => {
            let s = core::str::from_utf8(data).map_err(|_| "invalid UTF-8 in email")?;
            let e = EmailAddr::parse(s)?;
            Ok(format!(
                "{{\"validator\":\"email_addr\",\"status\":\"ok\",\"addr\":\"{}\"}}",
                e.0
            ))
        }
        "public_ip" | "ip" => {
            let s = core::str::from_utf8(data).map_err(|_| "invalid UTF-8 in IP")?;
            let ip = PublicIpAddr::parse(s)?;
            Ok(format!(
                "{{\"validator\":\"public_ip\",\"status\":\"ok\",\"ip\":\"{}\"}}",
                ip.0
            ))
        }
        "ip_addr" => {
            let s = core::str::from_utf8(data).map_err(|_| "invalid UTF-8 in IP")?;
            let ip = IpAddr::parse(s)?;
            let family = match ip { IpAddr::V4(_) => 4, IpAddr::V6(_) => 6 };
            Ok(format!(
                "{{\"validator\":\"ip_addr\",\"status\":\"ok\",\"family\":{family},\"ip\":\"{}\"}}",
                ip.canonical_string()
            ))
        }
        "cidr" => {
            let s = core::str::from_utf8(data).map_err(|_| "invalid UTF-8 in CIDR")?;
            let c = Cidr::parse(s)?;
            let family = match c.network { IpAddr::V4(_) => 4, IpAddr::V6(_) => 6 };
            Ok(format!(
                "{{\"validator\":\"cidr\",\"status\":\"ok\",\"family\":{family},\"cidr\":\"{}\",\"prefix_len\":{}}}",
                c.canonical_string(), c.prefix_len
            ))
        }
        _ => Err("unknown extended validator"),
    }
}

/// Panic-safe C ABI entry point for extended validators (`strict_json`, `safe_url`, `strict_utf8`, `email_addr`, `public_ip`).
///
/// # Safety
/// `kind_ptr`/`data_ptr` must be valid for their respective lengths and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn wimp_validate_ext_json(
    kind_ptr: *const u8,
    kind_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    out: *mut SecBuf,
) -> i32 {
    if kind_ptr.is_null() || data_ptr.is_null() || out.is_null() {
        return -1;
    }
    match catch_unwind(|| {
        let kind = core::str::from_utf8(slice::from_raw_parts(kind_ptr, kind_len)).map_err(|_| "utf8")?;
        let data = slice::from_raw_parts(data_ptr, data_len);
        let json = validate_ext_to_json(kind, data)?;
        let mut bytes = json.into_bytes();
        let buf = SecBuf {
            ptr: bytes.as_mut_ptr(),
            len: bytes.len(),
            cap: bytes.capacity(),
        };
        core::mem::forget(bytes);
        *out = buf;
        Ok::<(), &'static str>(())
    }) {
        Ok(Ok(())) => 0,
        Ok(Err(_)) => -2,
        Err(_) => -99,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_json_edge_cases() {
        assert!(StrictJson::parse(br#"{"a":1,"b":[true,null,-3.14e2,"ok\u0041"]}"#, 32, 100).is_ok());
        assert!(StrictJson::parse(br#"{"a":1,"a":2}"#, 32, 100).is_err());
        assert!(StrictJson::parse(br#"{"x":{"a":1,"a":2}}"#, 32, 100).is_err());
        assert!(StrictJson::parse(br#"{"s":"\uD800"}"#, 32, 100).is_err());
        assert!(StrictJson::parse(br#"{"s":"\uDC00"}"#, 32, 100).is_err());
        assert!(StrictJson::parse(br#"{"s":"\uD83D\uDE00"}"#, 32, 100).is_ok());
        assert!(StrictJson::parse(br#"{"s":"\u0000"}"#, 32, 100).is_err());
        assert!(StrictJson::parse(br#"{"s":"a	b"}"#, 32, 100).is_err()); // raw tab
        assert!(StrictJson::parse(br#"01"#, 32, 100).is_err());
        assert!(StrictJson::parse(br#"NaN"#, 32, 100).is_err());
        assert!(StrictJson::parse(br#"{} trailing"#, 32, 100).is_err());
        assert!(StrictJson::parse(b"\xef\xbb\xbf{}", 32, 100).is_err());
        let deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
        assert!(StrictJson::parse(deep.as_bytes(), 32, 1000).is_err());
    }

    #[test]
    fn safe_url_and_public_ip_ssrf_cases() {
        assert!(SafeUrl::parse("https://example.com/api/v1").is_ok());
        assert!(SafeUrl::parse("http://93.184.216.34:8080/ok").is_ok());
        assert!(SafeUrl::parse("https://[2606:2800:220:1:248:1893:25c8:1946]/").is_ok());
        for bad in [
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_INFO",
            "https://user@example.com/",
            "https://example.com\\@127.0.0.1/",
            "http://127.0.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://0.0.0.0/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://127.1/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[fe80::1]/",
            "http://[fc00::1]/",
            "http://localhost/",
            "http://svc.internal/",
            "https://example.com/#frag",
            "https://example.com/\r\nX:1",
        ] {
            assert!(SafeUrl::parse(bad).is_err(), "expected SafeUrl rejection for {bad}");
        }
        assert!(PublicIpAddr::parse("93.184.216.34").is_ok());
        assert!(PublicIpAddr::parse("127.0.0.1").is_err());
        assert!(PublicIpAddr::parse("0177.0.0.1").is_err());
        assert!(PublicIpAddr::parse("fe80::1%eth0").is_err());
    }

    #[test]
    fn strict_utf8_and_email_cases() {
        assert!(StrictUtf8::parse("hello 🌍\n".as_bytes()).is_ok());
        assert!(StrictUtf8::parse(&[0xC0, 0xAF]).is_err());
        assert!(StrictUtf8::parse("a\u{202E}b".as_bytes()).is_err());
        assert!(StrictUtf8::parse(b"a\x1b[31mb").is_err());
        assert!(StrictUtf8::parse(b"a\x00b").is_err());
        assert!(EmailAddr::parse("alice.bob+tag@example.com").is_ok());
        for bad in [
            "alice\r\nBcc:evil@x.com@example.com",
            "a@b@c.com",
            "\"quoted\"@example.com",
            "a..b@example.com",
            "a@localhost",
            "a;id@example.com",
            "-flag@example.com",
        ] {
            assert!(EmailAddr::parse(bad).is_err(), "expected EmailAddr rejection for {bad}");
        }
    }

    #[test]
    fn ip_addr_and_cidr_cases() {
        assert!(IpAddr::parse("10.0.0.5").is_ok());
        assert!(IpAddr::parse("127.0.0.1").is_ok());
        assert!(IpAddr::parse("fe80::1").is_ok());
        assert!(IpAddr::parse("0177.0.0.1").is_err());
        assert!(IpAddr::parse("127.1").is_err());
        assert!(IpAddr::parse("fe80::1%eth0").is_err());
        let c4 = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c4.contains(&IpAddr::parse("10.255.0.1").unwrap()));
        assert!(!c4.contains(&IpAddr::parse("11.0.0.1").unwrap()));
        let c0 = Cidr::parse("0.0.0.0/0").unwrap();
        assert!(c0.contains(&IpAddr::parse("93.184.216.34").unwrap()));
        let c6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(c6.contains(&IpAddr::parse("2001:db8::42").unwrap()));
        assert!(!c6.contains(&IpAddr::parse("2001:db9::1").unwrap()));
        assert!(!c6.contains(&IpAddr::parse("10.0.0.1").unwrap()));
        for bad in ["10.0.0.1/8", "10.0.0.0/33", "10.0.0.0/08", "10.0.0.0/", "10.0.0.0", "10.0.0.0/8/16", "2001:db8::1/32", "2001:db8::/129", "010.0.0.0/8"] {
            assert!(Cidr::parse(bad).is_err(), "expected Cidr rejection for {bad}");
        }
    }
}
