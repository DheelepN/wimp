// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-dependency hardened Rust runtime for wimp (v0.3.0-alpha.1).
//!
//! Includes:
//! - Non-leaking `Secret<T>` (no Debug/Display/PartialEq/Eq/Hash/Clone/Copy)
//! - Safe validators: `Hostname`, `ConfinedPath`, `LogSafeText`, `CsvSafeCell`
//! - Guaranteed O(|pat| * |text|) Thompson NFA `LinearRegex` (no backtracking ReDoS)
//! - Explicit streaming continuation `StreamStatus<T>` (`NeedMore(Option<usize>)`)
//! - Zero-copy core protocol parsers: DNS (RFC 6895/1035 + header/boundary/budget + modes),
//!   Ethernet/802.1Q, IPv4 (checksum), UDP (pseudo-header checksum), TCP, HTTP/1.1 (RFC 9112
//!   §3.2/§6.3 + streaming), TLS ClientHello + SNI (RFC 8446 + streaming), PCAP, PCAPNG,
//!   ARP, IPv6, ICMP, NTP, BGP, SSH, SMB2, HTTP/2, Modbus TCP, ELF64, PE/COFF, ASN.1 DER
//! - Panic-safe C ABI (`catch_unwind` + paired `wimp_free_buf`)
//!
//! HONESTY NOTICE:
//! - Memory erasure and constant-time execution are NOT guaranteed at this level.

use std::panic::catch_unwind;
use std::slice;

pub mod parser_api;
pub mod protocols;
pub mod validators_ext;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamStatus<T> {
    Complete(T, usize),
    NeedMore(Option<usize>),
}

// ============================================================
// 1. Secret wrapper (no Debug/Display/Eq/Hash/Clone/Copy)
// ============================================================

pub struct Secret<T>(T);

impl<T> Secret<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// Explicit audited unwrap; call sites are tracked by `wimp audit`.
    pub fn reveal(&self, reason: &'static str) -> Result<&T, &'static str> {
        if reason.trim().is_empty() {
            return Err("SEC019: reveal reason cannot be empty");
        }
        Ok(&self.0)
    }
}

/// Honest comparison helper — NOT constant-time guaranteed at this level.
pub fn explicit_eq_bytes(a: &Secret<Vec<u8>>, b: &Secret<Vec<u8>>) -> bool {
    if a.0.len() != b.0.len() {
        return false;
    }
    let mut acc = 0u8;
    for (&x, &y) in a.0.iter().zip(b.0.iter()) {
        acc |= x ^ y;
    }
    acc == 0
}

// ============================================================
// 2. Safe Validators & Sinks
// ============================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hostname(String);

impl Hostname {
    pub fn parse_labels(labels: &[&[u8]]) -> Result<Self, &'static str> {
        if labels.is_empty() {
            return Err("empty hostname");
        }
        let mut total = 0usize;
        for (i, lbl) in labels.iter().enumerate() {
            if lbl.is_empty() || lbl.len() > 63 {
                return Err("label length out of range 1..=63");
            }
            if lbl[0] == b'-' || lbl[lbl.len() - 1] == b'-' {
                return Err("label cannot start or end with '-'");
            }
            if !lbl.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') {
                return Err("invalid hostname character");
            }
            if i > 0 {
                total = total.checked_add(1).ok_or("length overflow")?;
            }
            total = total.checked_add(lbl.len()).ok_or("length overflow")?;
            if total > 253 {
                return Err("hostname exceeds 253 bytes");
            }
        }
        let mut out = String::with_capacity(total);
        for (i, lbl) in labels.iter().enumerate() {
            if i > 0 {
                out.push('.');
            }
            out.push_str(std::str::from_utf8(lbl).map_err(|_| "invalid utf8")?);
        }
        Ok(Self(out))
    }

    pub fn parse_bytes(raw: &[u8]) -> Result<Self, &'static str> {
        if raw.is_empty() || raw.ends_with(b".") {
            return Err("empty or trailing-dot hostname");
        }
        let labels: Vec<&[u8]> = raw.split(|&b| b == b'.').collect();
        Self::parse_labels(&labels)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

const WIN_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfinedPath(String);

impl ConfinedPath {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        if raw.is_empty() || raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') {
            return Err("path escapes root or contains forbidden char");
        }
        let bytes = raw.as_bytes();
        if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
            return Err("Windows drive prefix rejected");
        }
        for part in raw.split('/') {
            if part.is_empty() || part == "." || part == ".." {
                return Err("path traversal or empty/dot segment rejected");
            }
            if part.ends_with(' ') || part.ends_with('.') {
                return Err("trailing space or dot segment rejected");
            }
            let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
            if WIN_RESERVED.contains(&stem.as_str()) {
                return Err("reserved Windows device name rejected");
            }
        }
        Ok(Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogSafeText(String);

impl LogSafeText {
    pub fn sanitize(raw: &str) -> Self {
        let mut out = String::with_capacity(raw.len());
        let mut chars = raw.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                match chars.peek().copied() {
                    Some('[') => {
                        chars.next();
                        for nc in chars.by_ref() {
                            if ('@'..='~').contains(&nc) {
                                break;
                            }
                        }
                    }
                    Some(']') => {
                        chars.next();
                        while let Some(nc) = chars.next() {
                            if nc == '\x07' {
                                break;
                            }
                            if nc == '\x1b' && chars.peek() == Some(&'\\') {
                                chars.next();
                                break;
                            }
                        }
                    }
                    Some(_) => {
                        chars.next();
                    }
                    None => {}
                }
                continue;
            }
            let cp = c as u32;
            if matches!(cp, 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069) {
                continue;
            }
            if cp < 0x20 || cp == 0x7F {
                out.push(' ');
            } else {
                out.push(c);
            }
        }
        Self(out)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvSafeCell(String);

impl CsvSafeCell {
    pub fn sanitize(raw: &str) -> Self {
        let flat: String = raw
            .chars()
            .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
            .collect();
        let first = flat.chars().next();
        let lead_tab = flat.trim_start_matches(' ').starts_with('\t');
        let first_nw = flat.trim_start_matches([' ', '\t']).chars().next();
        let dangerous = matches!(first, Some('=' | '+' | '-' | '@' | '\t' | '\r'))
            || lead_tab
            || matches!(first_nw, Some('=' | '+' | '-' | '@'));
        if dangerous {
            Self(format!("'{flat}"))
        } else {
            Self(flat)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// ============================================================
// 3. Linear-time Thompson NFA Regex (O(|pat| * |text|))
// ============================================================

#[derive(Clone)]
enum NfaState {
    Lit(u8, usize),
    Any(usize),
    Split(usize, usize),
    Accept,
}

pub struct LinearRegex {
    states: Vec<NfaState>,
    start: usize,
}

impl LinearRegex {
    pub fn compile(pattern: &str) -> Result<Self, &'static str> {
        if pattern.len() > 256 {
            return Err("regex pattern exceeds 256-byte budget");
        }
        let bytes = pattern.as_bytes();
        let mut states = Vec::new();
        let mut pos = 0usize;

        fn new_state(states: &mut Vec<NfaState>, s: NfaState) -> usize {
            let idx = states.len();
            states.push(s);
            idx
        }

        fn patch(states: &mut [NfaState], outs: &[(usize, u8)], target: usize) {
            for &(sid, slot) in outs {
                match &mut states[sid] {
                    NfaState::Lit(_, o) | NfaState::Any(o) => *o = target,
                    NfaState::Split(o1, o2) => {
                        if slot == 1 {
                            *o1 = target;
                        } else {
                            *o2 = target;
                        }
                    }
                    NfaState::Accept => {}
                }
            }
        }

        type NfaFrag = Result<(usize, Vec<(usize, u8)>), &'static str>;

        fn parse_alt(
            b: &[u8],
            pos: &mut usize,
            states: &mut Vec<NfaState>,
        ) -> NfaFrag {
            let (mut s, mut outs) = parse_cat(b, pos, states)?;
            while *pos < b.len() && b[*pos] == b'|' {
                *pos += 1;
                let (s2, outs2) = parse_cat(b, pos, states)?;
                s = new_state(states, NfaState::Split(s, s2));
                outs.extend(outs2);
            }
            Ok((s, outs))
        }

        fn parse_cat(
            b: &[u8],
            pos: &mut usize,
            states: &mut Vec<NfaState>,
        ) -> NfaFrag {
            let mut start = None;
            let mut outs: Vec<(usize, u8)> = Vec::new();
            while *pos < b.len() && b[*pos] != b'|' && b[*pos] != b')' {
                let (s, o2) = parse_quant(b, pos, states)?;
                match start {
                    None => {
                        start = Some(s);
                        outs = o2;
                    }
                    Some(_) => {
                        patch(states, &outs, s);
                        outs = o2;
                    }
                }
            }
            match start {
                Some(st) => Ok((st, outs)),
                None => {
                    let e = new_state(states, NfaState::Split(usize::MAX, usize::MAX));
                    Ok((e, vec![(e, 1), (e, 2)]))
                }
            }
        }

        fn parse_quant(
            b: &[u8],
            pos: &mut usize,
            states: &mut Vec<NfaState>,
        ) -> NfaFrag {
            let (mut s, mut outs) = parse_atom(b, pos, states)?;
            while *pos < b.len() && matches!(b[*pos], b'*' | b'+' | b'?') {
                let q = b[*pos];
                *pos += 1;
                match q {
                    b'*' => {
                        let sp = new_state(states, NfaState::Split(s, usize::MAX));
                        patch(states, &outs, sp);
                        s = sp;
                        outs = vec![(sp, 2)];
                    }
                    b'+' => {
                        let sp = new_state(states, NfaState::Split(s, usize::MAX));
                        patch(states, &outs, sp);
                        outs = vec![(sp, 2)];
                    }
                    b'?' => {
                        let sp = new_state(states, NfaState::Split(s, usize::MAX));
                        s = sp;
                        outs.push((sp, 2));
                    }
                    _ => unreachable!(),
                }
            }
            Ok((s, outs))
        }

        fn parse_atom(
            b: &[u8],
            pos: &mut usize,
            states: &mut Vec<NfaState>,
        ) -> NfaFrag {
            if *pos >= b.len() {
                return Err("unexpected end of regex");
            }
            match b[*pos] {
                b'(' => {
                    *pos += 1;
                    let (s, o) = parse_alt(b, pos, states)?;
                    if *pos >= b.len() || b[*pos] != b')' {
                        return Err("unclosed '('");
                    }
                    *pos += 1;
                    Ok((s, o))
                }
                b'\\' => {
                    *pos += 1;
                    if *pos >= b.len() {
                        return Err("trailing '\\'");
                    }
                    let ch = b[*pos];
                    *pos += 1;
                    let st = new_state(states, NfaState::Lit(ch, usize::MAX));
                    Ok((st, vec![(st, 1)]))
                }
                b'.' => {
                    *pos += 1;
                    let st = new_state(states, NfaState::Any(usize::MAX));
                    Ok((st, vec![(st, 1)]))
                }
                b'*' | b'+' | b'?' => Err("unexpected quantifier"),
                ch => {
                    *pos += 1;
                    let st = new_state(states, NfaState::Lit(ch, usize::MAX));
                    Ok((st, vec![(st, 1)]))
                }
            }
        }

        let (start, outs) = parse_alt(bytes, &mut pos, &mut states)?;
        if pos != bytes.len() {
            return Err("unexpected ')'");
        }
        let acc = new_state(&mut states, NfaState::Accept);
        patch(&mut states, &outs, acc);
        Ok(Self { states, start })
    }

    fn closure(&self, init: &[usize], mark: &mut [usize], gen: usize, out: &mut Vec<usize>) {
        out.clear();
        let mut stack = Vec::new();
        for &s in init {
            if s < self.states.len() && mark[s] != gen {
                mark[s] = gen;
                stack.push(s);
                out.push(s);
            }
        }
        while let Some(sid) = stack.pop() {
            if let NfaState::Split(o1, o2) = self.states[sid] {
                for nxt in [o1, o2] {
                    if nxt < self.states.len() && mark[nxt] != gen {
                        mark[nxt] = gen;
                        stack.push(nxt);
                        out.push(nxt);
                    }
                }
            }
        }
    }

    pub fn fullmatch(&self, text: &[u8]) -> bool {
        let mut mark = vec![0usize; self.states.len()];
        let mut gen = 1usize;
        let mut cur = Vec::new();
        let mut nxt_raw = Vec::new();
        let mut nxt = Vec::new();
        self.closure(&[self.start], &mut mark, gen, &mut cur);
        for &ch in text {
            nxt_raw.clear();
            for &sid in &cur {
                match self.states[sid] {
                    NfaState::Lit(c, o) if c == ch => nxt_raw.push(o),
                    NfaState::Any(o) if ch != b'\n' => nxt_raw.push(o),
                    _ => {}
                }
            }
            if nxt_raw.is_empty() {
                return false;
            }
            gen = gen.wrapping_add(1).max(1);
            if gen == 1 {
                mark.fill(0);
            }
            self.closure(&nxt_raw, &mut mark, gen, &mut nxt);
            std::mem::swap(&mut cur, &mut nxt);
        }
        cur.iter().any(|&sid| matches!(self.states[sid], NfaState::Accept))
    }
}

// ============================================================
// 4. Hardened Core Protocol Parsers (zero-copy where contiguous)
// ============================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalMode {
    Strict,
    CanonicalBuild,
    RawPreserving,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsHeader {
    pub id: u16,
    pub qr: u8,
    pub opcode: u8,
    pub aa: u8,
    pub tc: u8,
    pub rd: u8,
    pub ra: u8,
    pub z: u8,
    pub ad: u8,
    pub cd: u8,
    pub rcode: u8,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl DnsHeader {
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() < 12 {
            return Err("DNS header truncated");
        }
        let id = u16::from_be_bytes([data[0], data[1]]);
        let flags = u16::from_be_bytes([data[2], data[3]]);
        Ok(Self {
            id,
            qr: ((flags >> 15) & 1) as u8,
            opcode: ((flags >> 11) & 0xF) as u8,
            aa: ((flags >> 10) & 1) as u8,
            tc: ((flags >> 9) & 1) as u8,
            rd: ((flags >> 8) & 1) as u8,
            ra: ((flags >> 7) & 1) as u8,
            z: ((flags >> 6) & 1) as u8,
            ad: ((flags >> 5) & 1) as u8,
            cd: ((flags >> 4) & 1) as u8,
            rcode: (flags & 0xF) as u8,
            qdcount: u16::from_be_bytes([data[4], data[5]]),
            ancount: u16::from_be_bytes([data[6], data[7]]),
            nscount: u16::from_be_bytes([data[8], data[9]]),
            arcount: u16::from_be_bytes([data[10], data[11]]),
        })
    }

    pub fn build(&self) -> [u8; 12] {
        let flags: u16 = ((self.qr as u16 & 1) << 15)
            | ((self.opcode as u16 & 0xF) << 11)
            | ((self.aa as u16 & 1) << 10)
            | ((self.tc as u16 & 1) << 9)
            | ((self.rd as u16 & 1) << 8)
            | ((self.ra as u16 & 1) << 7)
            | ((self.z as u16 & 1) << 6)
            | ((self.ad as u16 & 1) << 5)
            | ((self.cd as u16 & 1) << 4)
            | (self.rcode as u16 & 0xF);
        let mut out = [0u8; 12];
        out[0..2].copy_from_slice(&self.id.to_be_bytes());
        out[2..4].copy_from_slice(&flags.to_be_bytes());
        out[4..6].copy_from_slice(&self.qdcount.to_be_bytes());
        out[6..8].copy_from_slice(&self.ancount.to_be_bytes());
        out[8..10].copy_from_slice(&self.nscount.to_be_bytes());
        out[10..12].copy_from_slice(&self.arcount.to_be_bytes());
        out
    }
}

pub fn dns_parse_name<'a>(
    msg: &'a [u8],
    pos: usize,
    header_len: usize,
    max_wire: usize,
    prior_label_starts: &mut [bool],
    budget: &mut i64,
    strict: bool,
) -> Result<(Vec<&'a [u8]>, usize), &'static str> {
    if pos >= msg.len() {
        return Err("offset out of bounds");
    }
    let mut labels = Vec::new();
    let mut staged = Vec::new();
    let mut run = pos;
    let mut wire = 1usize;
    let mut end: Option<usize> = None;
    let mut p = pos;
    loop {
        if p >= msg.len() {
            return Err("truncated");
        }
        match msg[p] >> 6 {
            0 => {
                let n = (msg[p] & 63) as usize;
                if p < prior_label_starts.len() {
                    staged.push(p);
                }
                if n == 0 {
                    *budget -= 1;
                    if *budget < 0 {
                        return Err("message expansion budget exceeded");
                    }
                    for off in staged {
                        prior_label_starts[off] = true;
                    }
                    return Ok((labels, end.unwrap_or(p + 1)));
                }
                if p + 1 + n > msg.len() {
                    return Err("truncated");
                }
                wire = wire.checked_add(n + 1).ok_or("wire length overflow")?;
                if wire > max_wire {
                    return Err("name too long");
                }
                *budget -= (n + 1) as i64;
                if *budget < 0 {
                    return Err("message expansion budget exceeded");
                }
                labels.push(&msg[p + 1..p + 1 + n]);
                p += 1 + n;
            }
            3 => {
                if strict {
                    return Err("compression pointer rejected in strict mode");
                }
                if p + 1 >= msg.len() {
                    return Err("truncated");
                }
                let off = (((msg[p] & 63) as usize) << 8) | (msg[p + 1] as usize);
                if off < header_len {
                    return Err("pointer into header");
                }
                if off >= run {
                    return Err("pointer not strictly earlier");
                }
                if off >= prior_label_starts.len() || !prior_label_starts[off] {
                    return Err("pointer not on label boundary");
                }
                if end.is_none() {
                    end = Some(p + 2);
                }
                p = off;
                run = off;
            }
            _ => return Err("reserved label type"),
        }
    }
}

/// Zero-allocation DNS name validator (stack-staged label boundaries, no `Vec` allocation).
/// Returns the byte offset immediately after the name (or compression pointer).
#[inline]
pub fn dns_validate_name_zeroalloc(
    msg: &[u8],
    pos: usize,
    header_len: usize,
    max_wire: usize,
    prior_label_starts: &mut [u8],
    budget: &mut i64,
    strict: bool,
) -> Result<usize, &'static str> {
    if pos >= msg.len() {
        return Err("offset out of bounds");
    }
    let mut staged = [0u16; 128];
    let mut staged_len = 0usize;
    let mut run = pos;
    let mut wire = 1usize;
    let mut end: Option<usize> = None;
    let mut p = pos;
    loop {
        if p >= msg.len() {
            return Err("truncated");
        }
        match msg[p] >> 6 {
            0 => {
                let n = (msg[p] & 63) as usize;
                if p < prior_label_starts.len() && p <= u16::MAX as usize {
                    if staged_len >= staged.len() {
                        return Err("too many labels");
                    }
                    staged[staged_len] = p as u16;
                    staged_len += 1;
                }
                if n == 0 {
                    *budget -= 1;
                    if *budget < 0 {
                        return Err("message expansion budget exceeded");
                    }
                    for &off in &staged[..staged_len] {
                        prior_label_starts[off as usize] = 1;
                    }
                    return Ok(end.unwrap_or(p + 1));
                }
                if p + 1 + n > msg.len() {
                    return Err("truncated");
                }
                wire = wire.checked_add(n + 1).ok_or("wire length overflow")?;
                if wire > max_wire {
                    return Err("name too long");
                }
                *budget -= (n + 1) as i64;
                if *budget < 0 {
                    return Err("message expansion budget exceeded");
                }
                p += 1 + n;
            }
            3 => {
                if strict {
                    return Err("compression pointer rejected in strict mode");
                }
                if p + 1 >= msg.len() {
                    return Err("truncated");
                }
                let off = (((msg[p] & 63) as usize) << 8) | (msg[p + 1] as usize);
                if off < header_len {
                    return Err("pointer into header");
                }
                if off >= run {
                    return Err("pointer not strictly earlier");
                }
                if off >= prior_label_starts.len() || prior_label_starts[off] == 0 {
                    return Err("pointer not on label boundary");
                }
                if end.is_none() {
                    end = Some(p + 2);
                }
                p = off;
                run = off;
            }
            _ => return Err("reserved label type"),
        }
    }
}

/// Zero-allocation full DNS message validator (for <=512 B UDP packets, zero heap allocation).
/// Enforces the same header, record-count, label-boundary, expansion-budget, and trailing-byte checks
/// as `DnsMessage::parse`, returning the parsed `(qdcount, rr_count)` pair.
pub fn dns_validate_message_zeroalloc(
    data: &[u8],
    mode: CanonicalMode,
    expand_budget: i64,
    reject_trailing: bool,
    max_records: usize,
) -> Result<(u16, usize), &'static str> {
    if data.len() < 12 {
        return Err("DNS header truncated");
    }
    let qdcount = u16::from_be_bytes([data[4], data[5]]);
    let ancount = u16::from_be_bytes([data[6], data[7]]);
    let nscount = u16::from_be_bytes([data[8], data[9]]);
    let arcount = u16::from_be_bytes([data[10], data[11]]);
    let rr_n = (ancount as usize) + (nscount as usize) + (arcount as usize);
    if (qdcount as usize) + rr_n > max_records {
        return Err("DNS record count exceeds budget");
    }
    let strict = mode == CanonicalMode::Strict;
    let mut stack_bm = [0u8; 512];
    let mut heap_bm: Vec<u8>;
    let bitmap: &mut [u8] = if data.len() <= 512 {
        &mut stack_bm[..data.len()]
    } else {
        heap_bm = vec![0u8; data.len()];
        &mut heap_bm[..]
    };
    let mut budget = expand_budget;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = dns_validate_name_zeroalloc(data, pos, 12, 255, bitmap, &mut budget, strict)?;
        if pos + 4 > data.len() {
            return Err("DNS question truncated");
        }
        pos += 4;
    }
    for _ in 0..rr_n {
        pos = dns_validate_name_zeroalloc(data, pos, 12, 255, bitmap, &mut budget, strict)?;
        if pos + 10 > data.len() {
            return Err("DNS RR truncated");
        }
        let rdlen = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > data.len() {
            return Err("DNS rdata truncated");
        }
        pos += rdlen;
    }
    if reject_trailing && pos != data.len() {
        return Err("trailing bytes rejected");
    }
    Ok((qdcount, rr_n))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion<'a> {
    pub labels: Vec<&'a [u8]>,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord<'a> {
    pub labels: Vec<&'a [u8]>,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    pub rdata: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage<'a> {
    pub header: DnsHeader,
    pub questions: Vec<DnsQuestion<'a>>,
    pub records: Vec<DnsRecord<'a>>,
    pub raw: Option<&'a [u8]>,
}

impl<'a> DnsMessage<'a> {
    pub fn parse(
        data: &'a [u8],
        mode: CanonicalMode,
        expand_budget: i64,
        reject_trailing: bool,
        max_records: usize,
    ) -> Result<Self, &'static str> {
        let header = DnsHeader::parse(data)?;
        let total_rr = (header.qdcount as usize)
            + (header.ancount as usize)
            + (header.nscount as usize)
            + (header.arcount as usize);
        if total_rr > max_records {
            return Err("DNS record count exceeds budget");
        }
        let strict = mode == CanonicalMode::Strict;
        // Stack-allocated 512-byte bitmap for standard UDP DNS packets (zero heap alloc for bitmap!)
        let mut stack_bm = [false; 512];
        let mut heap_bm: Vec<bool>;
        let bitmap: &mut [bool] = if data.len() <= 512 {
            &mut stack_bm[..data.len()]
        } else {
            heap_bm = vec![false; data.len()];
            &mut heap_bm[..]
        };
        let mut budget = expand_budget;
        let mut pos = 12usize;
        let mut questions = Vec::with_capacity((header.qdcount as usize).min(4));
        for _ in 0..header.qdcount {
            let (labels, npos) = dns_parse_name(data, pos, 12, 255, bitmap, &mut budget, strict)?;
            pos = npos;
            if pos + 4 > data.len() {
                return Err("DNS question truncated");
            }
            let qtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
            let qclass = u16::from_be_bytes([data[pos + 2], data[pos + 3]]);
            pos += 4;
            questions.push(DnsQuestion { labels, qtype, qclass });
        }
        let rr_n = (header.ancount as usize) + (header.nscount as usize) + (header.arcount as usize);
        let mut records = Vec::with_capacity(rr_n.min(4));
        for _ in 0..rr_n {
            let (labels, npos) = dns_parse_name(data, pos, 12, 255, bitmap, &mut budget, strict)?;
            pos = npos;
            if pos + 10 > data.len() {
                return Err("DNS RR truncated");
            }
            let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
            let rclass = u16::from_be_bytes([data[pos + 2], data[pos + 3]]);
            let ttl = u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]);
            let rdlen = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
            pos += 10;
            if pos + rdlen > data.len() {
                return Err("DNS rdata truncated");
            }
            let rdata = &data[pos..pos + rdlen];
            pos += rdlen;
            records.push(DnsRecord { labels, rtype, rclass, ttl, rdata });
        }
        if reject_trailing && pos != data.len() {
            return Err("trailing bytes rejected");
        }
        Ok(Self {
            header,
            questions,
            records,
            raw: if mode == CanonicalMode::RawPreserving { Some(data) } else { None },
        })
    }

    pub fn build_canonical(&self) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&self.header.build());
        for q in &self.questions {
            for lbl in &q.labels {
                if lbl.is_empty() || lbl.len() > 63 {
                    return Err("invalid label length");
                }
                out.push(lbl.len() as u8);
                out.extend_from_slice(lbl);
            }
            out.push(0);
            out.extend_from_slice(&q.qtype.to_be_bytes());
            out.extend_from_slice(&q.qclass.to_be_bytes());
        }
        for r in &self.records {
            for lbl in &r.labels {
                if lbl.is_empty() || lbl.len() > 63 {
                    return Err("invalid label length");
                }
                out.push(lbl.len() as u8);
                out.extend_from_slice(lbl);
            }
            out.push(0);
            out.extend_from_slice(&r.rtype.to_be_bytes());
            out.extend_from_slice(&r.rclass.to_be_bytes());
            out.extend_from_slice(&r.ttl.to_be_bytes());
            let rlen = u16::try_from(r.rdata.len()).map_err(|_| "rdata > u16::MAX")?;
            out.extend_from_slice(&rlen.to_be_bytes());
            out.extend_from_slice(r.rdata);
        }
        Ok(out)
    }
}

pub fn internet_checksum(buf: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < buf.len() {
        sum += u16::from_be_bytes([buf[i], buf[i + 1]]) as u32;
        i += 2;
    }
    if i < buf.len() {
        sum += (buf[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthFrame<'a> {
    pub dst: &'a [u8],
    pub src: &'a [u8],
    pub vlan_tci: Option<u16>,
    pub ethertype: u16,
    pub payload: &'a [u8],
}

impl<'a> EthFrame<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, &'static str> {
        if data.len() < 14 {
            return Err("Ethernet truncated");
        }
        let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
        let mut off = 14usize;
        let mut vlan_tci = None;
        if ethertype == 0x8100 {
            if data.len() < 18 {
                return Err("802.1Q truncated");
            }
            vlan_tci = Some(u16::from_be_bytes([data[14], data[15]]));
            ethertype = u16::from_be_bytes([data[16], data[17]]);
            off = 18;
        }
        Ok(Self { dst: &data[0..6], src: &data[6..12], vlan_tci, ethertype, payload: &data[off..] })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IPv4Header<'a> {
    pub ihl: u8,
    pub total_len: u16,
    pub protocol: u8,
    pub src: &'a [u8],
    pub dst: &'a [u8],
    pub options: &'a [u8],
}

impl<'a> IPv4Header<'a> {
    pub fn parse(data: &'a [u8], verify_csum: bool) -> Result<(Self, usize), &'static str> {
        if data.len() < 20 {
            return Err("IPv4 truncated");
        }
        let ver = data[0] >> 4;
        let ihl = data[0] & 0xF;
        if ver != 4 || ihl < 5 {
            return Err("invalid IPv4 version/IHL");
        }
        let hlen = (ihl as usize) * 4;
        if hlen > data.len() {
            return Err("IPv4 options truncated");
        }
        let tlen = u16::from_be_bytes([data[2], data[3]]);
        if (tlen as usize) < hlen || (tlen as usize) > data.len() {
            return Err("IPv4 total_len out of bounds");
        }
        if verify_csum && internet_checksum(&data[..hlen]) != 0 {
            return Err("IPv4 checksum mismatch");
        }
        Ok((Self { ihl, total_len: tlen, protocol: data[9], src: &data[12..16], dst: &data[16..20], options: &data[20..hlen] }, hlen))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpHeader<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub flags: u8,
    pub options: &'a [u8],
    pub payload: &'a [u8],
}

impl<'a> TcpHeader<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, &'static str> {
        if data.len() < 20 {
            return Err("TCP truncated");
        }
        let doff = data[12] >> 4;
        if doff < 5 {
            return Err("TCP data_offset < 5");
        }
        let hlen = (doff as usize) * 4;
        if hlen > data.len() {
            return Err("TCP options truncated");
        }
        Ok(Self {
            src_port: u16::from_be_bytes([data[0], data[1]]),
            dst_port: u16::from_be_bytes([data[2], data[3]]),
            flags: data[13],
            options: &data[20..hlen],
            payload: &data[hlen..],
        })
    }
}

// ============================================================
// 5. HTTP/1.1 (RFC 9112 §3.2 / §6.3 + streaming NeedMore)
// ============================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http1Request<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub version: &'a str,
    pub headers: Vec<(&'a str, &'a str)>,
    pub body: Vec<u8>,
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

pub fn http1_parse_stream<'a>(
    data: &'a [u8],
    max_header_bytes: usize,
    max_headers: usize,
    max_body_bytes: usize,
) -> Result<StreamStatus<Http1Request<'a>>, &'static str> {
    let sep = match find_subslice(data, b"\r\n\r\n") {
        Some(i) => i,
        None => {
            if data.len() > max_header_bytes {
                return Err("HTTP/1.1 header exceeds budget");
            }
            return Ok(StreamStatus::NeedMore(None));
        }
    };
    if sep > max_header_bytes {
        return Err("HTTP/1.1 header exceeds budget");
    }
    let head = &data[..sep];
    let rest = &data[sep + 4..];
    let mut lines = Vec::new();
    let mut start = 0usize;
    while start <= head.len() {
        if let Some(rel) = find_subslice(&head[start..], b"\r\n") {
            lines.push(&head[start..start + rel]);
            start += rel + 2;
        } else {
            lines.push(&head[start..]);
            break;
        }
    }
    if lines.is_empty() {
        return Err("empty HTTP/1.1 request");
    }
    for ln in &lines {
        if ln.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0) {
            return Err("bare CR/LF or NUL in HTTP/1.1 header");
        }
    }
    let req_parts: Vec<&[u8]> = lines[0].split(|&b| b == b' ').collect();
    if req_parts.len() != 3 || (req_parts[2] != b"HTTP/1.0" && req_parts[2] != b"HTTP/1.1") {
        return Err("invalid HTTP/1.1 request line");
    }
    if req_parts[0].is_empty() || req_parts[0].iter().any(|&c| c <= 32 || c >= 127) {
        return Err("invalid HTTP/1.1 method");
    }
    if req_parts[1].iter().any(|&c| c <= 32 || c >= 127) {
        return Err("invalid HTTP/1.1 target");
    }
    let method = std::str::from_utf8(req_parts[0]).map_err(|_| "non-utf8 method")?;
    let target = std::str::from_utf8(req_parts[1]).map_err(|_| "non-utf8 target")?;
    let version = std::str::from_utf8(req_parts[2]).map_err(|_| "non-utf8 version")?;
    if lines.len() - 1 > max_headers {
        return Err("too many HTTP/1.1 headers");
    }
    let mut headers = Vec::with_capacity((lines.len() - 1).min(16));
    let mut cl_values: Vec<usize> = Vec::new();
    let mut te_values: Vec<&str> = Vec::new();
    let mut host_count = 0usize;
    for hline in &lines[1..] {
        let colon = hline.iter().position(|&b| b == b':').ok_or("malformed header")?;
        let k_raw = &hline[..colon];
        let v_raw = &hline[colon + 1..];
        if k_raw.is_empty() || k_raw.ends_with(b" ") || k_raw.ends_with(b"\t") || k_raw.iter().any(|&c| c <= 32 || c >= 127) {
            return Err("invalid header name");
        }
        if v_raw.iter().any(|&c| (c < 32 && c != 9) || c == 127) {
            return Err("CTL in header value");
        }
        let k = std::str::from_utf8(k_raw).map_err(|_| "non-utf8 header name")?;
        let v = std::str::from_utf8(v_raw).map_err(|_| "non-utf8 header value")?.trim_matches(|c| c == ' ' || c == '\t');
        if k.eq_ignore_ascii_case("content-length") {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid Content-Length");
            }
            let cl = v.parse::<usize>().map_err(|_| "Content-Length overflow")?;
            cl_values.push(cl);
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            te_values.push(v);
        } else if k.eq_ignore_ascii_case("host") {
            host_count += 1;
        }
        headers.push((k, v));
    }
    if version == "HTTP/1.1" && host_count != 1 {
        return Err("RFC 9112 §3.2: HTTP/1.1 requires exactly one Host");
    }
    if !te_values.is_empty() && !cl_values.is_empty() {
        return Err("RFC 9112 §6.3: conflicting TE and CL");
    }
    if cl_values.len() > 1 {
        return Err("RFC 9112 §6.3: duplicate CL");
    }
    if !te_values.is_empty() {
        if te_values.len() != 1 || !te_values[0].eq_ignore_ascii_case("chunked") {
            return Err("only single strict chunked TE supported");
        }
        let mut p = 0usize;
        let mut body = Vec::new();
        loop {
            let nl = match find_subslice(&rest[p..], b"\r\n") {
                Some(rel) => p + rel,
                None => return Ok(StreamStatus::NeedMore(None)),
            };
            let sz_raw = &rest[p..nl];
            if sz_raw.is_empty() || sz_raw.len() > 16 || !sz_raw.iter().all(|b| b.is_ascii_hexdigit()) {
                return Err("invalid chunk size");
            }
            let sz_str = std::str::from_utf8(sz_raw).map_err(|_| "bad chunk hex")?;
            let sz = usize::from_str_radix(sz_str, 16).map_err(|_| "chunk overflow")?;
            p = nl + 2;
            if sz == 0 {
                if rest.len() < p + 2 {
                    return Ok(StreamStatus::NeedMore(Some(p + 2 - rest.len())));
                }
                if &rest[p..p + 2] != b"\r\n" {
                    return Err("invalid chunk terminator");
                }
                return Ok(StreamStatus::Complete(
                    Http1Request { method, target, version, headers, body },
                    sep + 4 + p + 2,
                ));
            }
            if body.len().checked_add(sz).ok_or("body overflow")? > max_body_bytes {
                return Err("chunked body exceeds budget");
            }
            if rest.len() < p + sz + 2 {
                return Ok(StreamStatus::NeedMore(Some(p + sz + 2 - rest.len())));
            }
            body.extend_from_slice(&rest[p..p + sz]);
            if &rest[p + sz..p + sz + 2] != b"\r\n" {
                return Err("missing CRLF after chunk");
            }
            p += sz + 2;
        }
    } else if let Some(&cl) = cl_values.first() {
        if cl > max_body_bytes {
            return Err("body exceeds budget");
        }
        if rest.len() < cl {
            return Ok(StreamStatus::NeedMore(Some(cl - rest.len())));
        }
        return Ok(StreamStatus::Complete(
            Http1Request { method, target, version, headers, body: rest[..cl].to_vec() },
            sep + 4 + cl,
        ));
    }
    Ok(StreamStatus::Complete(
        Http1Request { method, target, version, headers, body: Vec::new() },
        sep + 4,
    ))
}

// ============================================================
// 6. TLS ClientHello + SNI + streaming NeedMore
// ============================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientHello<'a> {
    pub record_version: u16,
    pub legacy_version: u16,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<(u16, &'a [u8])>,
}

pub fn tls_parse_stream<'a>(
    data: &'a [u8],
    max_extensions: usize,
) -> Result<StreamStatus<TlsClientHello<'a>>, &'static str> {
    if data.len() < 5 {
        return Ok(StreamStatus::NeedMore(Some(5 - data.len())));
    }
    if data[0] != 0x16 {
        return Err("not a TLS handshake record");
    }
    let rec_ver = u16::from_be_bytes([data[1], data[2]]);
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if rec_len > 16_384 {
        return Err("TLS record > 16384");
    }
    if data.len() < 5 + rec_len {
        return Ok(StreamStatus::NeedMore(Some(5 + rec_len - data.len())));
    }
    let hs = &data[5..5 + rec_len];
    if hs.len() < 4 || hs[0] != 0x01 {
        return Err("not a TLS ClientHello");
    }
    let hlen = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if 4 + hlen != hs.len() {
        return Err("ClientHello length mismatch");
    }
    let b = &hs[4..];
    if b.len() < 35 {
        return Err("ClientHello truncated");
    }
    let legacy_version = u16::from_be_bytes([b[0], b[1]]);
    let mut p = 34usize;
    let sid_len = b[p] as usize;
    p += 1;
    if sid_len > 32 || p + sid_len > b.len() {
        return Err("invalid session_id");
    }
    p += sid_len;
    if p + 2 > b.len() {
        return Err("cipher_suites truncated");
    }
    let cs_len = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    p += 2;
    if cs_len == 0 || !cs_len.is_multiple_of(2) || p + cs_len > b.len() {
        return Err("invalid cipher_suites");
    }
    let mut cipher_suites = Vec::with_capacity((cs_len / 2).min(32));
    for i in (0..cs_len).step_by(2) {
        cipher_suites.push(u16::from_be_bytes([b[p + i], b[p + i + 1]]));
    }
    p += cs_len;
    if p >= b.len() {
        return Err("compression_methods truncated");
    }
    let cm_len = b[p] as usize;
    p += 1;
    if cm_len == 0 || p + cm_len > b.len() {
        return Err("invalid compression_methods");
    }
    p += cm_len;
    let mut extensions = Vec::new();
    if p < b.len() {
        if p + 2 > b.len() {
            return Err("extensions length truncated");
        }
        let ext_total = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
        p += 2;
        if p + ext_total != b.len() {
            return Err("extensions total mismatch");
        }
        let end = p + ext_total;
        let mut seen = Vec::<u16>::new();
        while p < end {
            if extensions.len() >= max_extensions {
                return Err("too many extensions");
            }
            if p + 4 > end {
                return Err("extension header truncated");
            }
            let et = u16::from_be_bytes([b[p], b[p + 1]]);
            let el = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
            p += 4;
            if seen.contains(&et) {
                return Err("duplicate TLS extension");
            }
            seen.push(et);
            if p + el > end {
                return Err("extension truncated");
            }
            extensions.push((et, &b[p..p + el]));
            p += el;
        }
    }
    Ok(StreamStatus::Complete(
        TlsClientHello { record_version: rec_ver, legacy_version, cipher_suites, extensions },
        5 + rec_len,
    ))
}

pub fn tls_extract_sni(hello: &TlsClientHello<'_>) -> Result<Option<Hostname>, &'static str> {
    let raw = match hello.extensions.iter().find(|&&(t, _)| t == 0x0000) {
        Some(&(_, ev)) => ev,
        None => return Ok(None),
    };
    if raw.len() < 2 {
        return Err("SNI truncated");
    }
    let llen = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    if 2 + llen != raw.len() {
        return Err("SNI list length mismatch");
    }
    let mut p = 2usize;
    let mut found = Vec::new();
    while p < raw.len() {
        if p + 3 > raw.len() {
            return Err("SNI entry truncated");
        }
        let ntype = raw[p];
        let nlen = u16::from_be_bytes([raw[p + 1], raw[p + 2]]) as usize;
        p += 3;
        if nlen == 0 || p + nlen > raw.len() {
            return Err("SNI name invalid");
        }
        if ntype == 0 {
            found.push(&raw[p..p + nlen]);
        }
        p += nlen;
    }
    if found.len() > 1 {
        return Err("duplicate SNI host_name");
    }
    match found.first() {
        Some(b) => Ok(Some(Hostname::parse_bytes(b)?)),
        None => Ok(None),
    }
}

// ============================================================
// 7. Panic-safe C ABI exports
// ============================================================

#[repr(C)]
pub struct SecBuf {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

/// # Safety
/// - `data` must be valid for reads of `len` bytes and remain immutable during the call.
/// - `out` must be a valid, aligned, writable pointer to a `SecBuf`.
/// - On return code `0`, caller owns `*out` and MUST release it via `wimp_free_buf`.
#[no_mangle]
pub unsafe extern "C" fn wimp_dns_validate_query(
    data: *const u8,
    len: usize,
    expand_budget: i64,
    out: *mut SecBuf,
) -> i32 {
    if data.is_null() || out.is_null() {
        return -1;
    }
    let res = catch_unwind(|| {
        let slice = slice::from_raw_parts(data, len);
        let msg = match DnsMessage::parse(slice, CanonicalMode::CanonicalBuild, expand_budget, true, 256) {
            Ok(m) => m,
            Err(_) => return -2,
        };
        let q = match msg.questions.first() {
            Some(q) => q,
            None => return -2,
        };
        match Hostname::parse_labels(&q.labels) {
            Ok(h) => {
                let mut bytes = h.0.into_bytes();
                let ptr = bytes.as_mut_ptr();
                let blen = bytes.len();
                let bcap = bytes.capacity();
                std::mem::forget(bytes);
                *out = SecBuf { ptr, len: blen, cap: bcap };
                0
            }
            Err(_) => -2,
        }
    });
    res.unwrap_or(-99)
}

/// # Safety
/// `buf` must either have a null `ptr` or be a `SecBuf` previously returned by this library
/// and not yet freed (calling twice is undefined behavior).
#[no_mangle]
pub unsafe extern "C" fn wimp_free_buf(buf: SecBuf) {
    if !buf.ptr.is_null() && buf.cap > 0 {
        let _ = catch_unwind(|| {
            let _ = Vec::from_raw_parts(buf.ptr, buf.len, buf.cap);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_http1_one_byte_splits() {
        let full = b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        for cut in 0..full.len() {
            let res = http1_parse_stream(&full[..cut], 4096, 32, 4096).unwrap();
            assert!(matches!(res, StreamStatus::NeedMore(_)), "cut={cut} should NeedMore");
        }
        match http1_parse_stream(full, 4096, 32, 4096).unwrap() {
            StreamStatus::Complete(req, consumed) => {
                assert_eq!(req.body, b"hello");
                assert_eq!(consumed, full.len());
            }
            _ => panic!("expected Complete"),
        }
    }

    #[test]
    fn streaming_tls_one_byte_splits() {
        let host = b"api.example.com";
        let mut sni_e = vec![0u8];
        sni_e.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_e.extend_from_slice(host);
        let mut sni_ext = (sni_e.len() as u16).to_be_bytes().to_vec();
        sni_ext.extend_from_slice(&sni_e);
        let mut exts = 0u16.to_be_bytes().to_vec();
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);
        let mut body = 0x0303u16.to_be_bytes().to_vec();
        body.extend_from_slice(&[0x55; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut hs = vec![1, ((body.len() >> 16) & 0xFF) as u8, ((body.len() >> 8) & 0xFF) as u8, (body.len() & 0xFF) as u8];
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        for cut in 0..rec.len() {
            assert!(matches!(tls_parse_stream(&rec[..cut], 16).unwrap(), StreamStatus::NeedMore(_)));
        }
        if let StreamStatus::Complete(ch, n) = tls_parse_stream(&rec, 16).unwrap() {
            assert_eq!(n, rec.len());
            assert_eq!(tls_extract_sni(&ch).unwrap().unwrap().as_str(), "api.example.com");
        } else {
            panic!("expected Complete");
        }
    }

    #[test]
    fn linear_regex_and_dns_guards() {
        let rx = LinearRegex::compile("(a+)+").unwrap();
        assert!(rx.fullmatch(&[b'a'; 20]));
        assert!(!rx.fullmatch(&[b'a'; 500].iter().copied().chain(std::iter::once(b'!')).collect::<Vec<_>>()));
        let msg = b"\x12\x34\x01\x20\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
        let p = DnsMessage::parse(msg, CanonicalMode::Strict, 4096, true, 256).unwrap();
        assert_eq!(p.build_canonical().unwrap(), msg);
        assert_eq!(Hostname::parse_labels(&p.questions[0].labels).unwrap().as_str(), "example.com");
        assert!(LogSafeText::sanitize("a\u{202e}\x1b[31m\x7fb").as_str() == "a b");
        assert!(CsvSafeCell::sanitize(" \t=1+1").as_str().starts_with('\''));
        assert!(ConfinedPath::parse("CON.txt").is_err());
    }

    #[test]
    fn zeroalloc_dns_and_cve_class_replays() {
        // Valid DNS strict + canonical round-trip
        let ok = b"\x12\x34\x01\x20\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
        assert_eq!(dns_validate_message_zeroalloc(ok, CanonicalMode::Strict, 4096, true, 256).unwrap(), (1, 0));
        // Header pointer (0xc000 -> offset 0 < 12)
        let hdr_ptr = b"\x12\x34\x01\x20\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x00\x00\x01\x00\x01";
        assert!(dns_validate_message_zeroalloc(hdr_ptr, CanonicalMode::CanonicalBuild, 4096, true, 256).is_err());
        // Self-loop pointer (0xc00c -> offset 12 == run)
        let self_loop = b"\x12\x34\x01\x20\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01";
        assert!(dns_validate_message_zeroalloc(self_loop, CanonicalMode::CanonicalBuild, 4096, true, 256).is_err());
        // Mid-label pointer (points to offset 13 inside label starting at 12)
        let mid_ptr = b"\x12\x34\x01\x20\x00\x02\x00\x00\x00\x00\x00\x00\x03foo\x00\x00\x01\x00\x01\xc0\x0d\x00\x01\x00\x01";
        assert!(dns_validate_message_zeroalloc(mid_ptr, CanonicalMode::CanonicalBuild, 4096, true, 256).is_err());
        // Compression bomb (2,143 B wire -> >4,096 B cap)
        let mut bomb = vec![0, 1, 0x01, 0x00, 0, 1, 0, 156, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
        let mut prev = 12usize;
        for _ in 0..126 {
            let cur = bomb.len();
            bomb.extend_from_slice(&[1, b'a', (0xC0 | (prev >> 8)) as u8, (prev & 0xFF) as u8, 0, 16, 0, 1, 0, 0, 0, 60, 0, 0]);
            prev = cur;
        }
        for _ in 0..30 {
            bomb.extend_from_slice(&[(0xC0 | (prev >> 8)) as u8, (prev & 0xFF) as u8, 0, 16, 0, 1, 0, 0, 0, 60, 0, 0]);
        }
        assert!(dns_validate_message_zeroalloc(&bomb, CanonicalMode::CanonicalBuild, 4096, true, 256).is_err());
        assert!(DnsMessage::parse(&bomb, CanonicalMode::CanonicalBuild, 4096, true, 256).is_err());
        // HTTP/1.1 smuggling & Unicode digit rejection
        assert!(http1_parse_stream(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 4096, 32, 4096).is_err());
        assert!(http1_parse_stream(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nx", 4096, 32, 4096).is_err());
        assert!(http1_parse_stream(b"GET / HTTP/1.1\r\n\r\n", 4096, 32, 4096).is_err());
        assert!(http1_parse_stream("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: \u{00b3}\r\n\r\n".as_bytes(), 4096, 32, 4096).is_err());
        assert!(http1_parse_stream(b"GET /bad\xba HTTP/1.1\r\nHost: a\r\n\r\n", 4096, 32, 4096).is_err());
        // ConfinedPath edge cases
        for bad in ["../a", "a/../b", "/etc/passwd", "C:\\Windows\\win.ini", "sub/a. ", "sub/a.", "LPT9.log", "a\0b"] {
            assert!(ConfinedPath::parse(bad).is_err(), "should reject {bad:?}");
        }
        assert!(ConfinedPath::parse("safe/dir/file.txt").is_ok());
        // Secret reveal requires non-empty reason
        let sec = Secret::new(vec![1u8, 2, 3]);
        assert!(sec.reveal("").is_err());
        assert!(sec.reveal("   ").is_err());
        assert_eq!(sec.reveal("audit-test").unwrap(), &vec![1u8, 2, 3]);
        // LogSafeText strips OSC, CSI, bidi overrides, and C0/DEL
        assert_eq!(LogSafeText::sanitize("ok\x1b]0;title\x07\x1b[31m\u{202e}\u{2066}!\r\n").as_str(), "ok!  ");
        // CsvSafeCell catches leading space + tab + formula
        for cell in ["=1+1", "+cmd", "-1", "@sum", "\t1", " \t=1+1", "  +2"] {
            assert!(CsvSafeCell::sanitize(cell).as_str().starts_with('\''), "should quote {cell:?}");
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(2)]
    fn prove_eth_frame_no_panic() {
        let buf: [u8; 20] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let _ = EthFrame::parse(&buf[..len]);
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn prove_ipv4_header_no_panic_and_bounds() {
        let buf: [u8; 24] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        if let Ok((hdr, consumed)) = IPv4Header::parse(&buf[..len], false) {
            assert!(consumed >= 20 && consumed <= 60);
            assert!(consumed <= len);
            assert!(hdr.ihl >= 5 && hdr.ihl <= 15);
        }
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn prove_tcp_header_no_panic() {
        let buf: [u8; 24] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let _ = TcpHeader::parse(&buf[..len]);
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn prove_dns_header_no_panic() {
        let buf: [u8; 16] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let _ = DnsHeader::parse(&buf[..len]);
    }

    #[kani::proof]
    #[kani::unwind(7)]
    fn prove_dns_name_zeroalloc_bounded_no_panic() {
        let buf: [u8; 16] = kani::any();
        let len: usize = kani::any();
        kani::assume(len >= 12 && len <= buf.len());
        let strict: bool = kani::any();
        let mut bitmap = [0u8; 16];
        let mut budget: i64 = 16;
        let _ = dns_validate_name_zeroalloc(&buf[..len], 12, 12, 255, &mut bitmap, &mut budget, strict);
    }
}
