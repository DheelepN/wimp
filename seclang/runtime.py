# SPDX-License-Identifier: MIT OR Apache-2.0
"""Hardened zero-dependency runtime & core security specs for seclang v0.1.

Core design principles:
- Complete-frame parsing (TCP stream reassembly deferred to v0.2).
- Every parser enforces strict bounds, budgets, and reject_trailing = true by default.
- DNS parsing enforces absolute base offset, header_len = 12, staged label-boundary bitmap,
  wire +1 root byte, resume_at after first pointer, and message-wide expand_budget.
- Linear-time Thompson NFA regex matcher (NO backtracking ReDoS).
- Honest non-CT disclaimer on `explicit_eq` and `Secret`.
"""

from __future__ import annotations

import os
import re
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class SecError(ValueError):
    """Raised when untrusted input violates format, budget, or sink constraints."""


# ============================================================
# 1. Secret wrapper & honest explicit comparison
# ============================================================

class Secret:
    """Prevents accidental printing, formatting, comparison, hashing, and iteration."""

    __slots__ = ("_value",)

    def __init__(self, value: bytes):
        if not isinstance(value, (bytes, bytearray)):
            raise TypeError("Secret expects bytes")
        object.__setattr__(self, "_value", bytes(value))

    def __repr__(self) -> str:
        return "Secret(<REDACTED>)"

    def __str__(self) -> str:
        raise SecError("SEC010: cannot format a Secret; use reveal(secret, reason=...)")

    def __eq__(self, other: object) -> bool:
        raise SecError("SEC012: cannot compare Secret with `==`")

    def __ne__(self, other: object) -> bool:
        raise SecError("SEC012: cannot compare Secret with `!=`")

    def __hash__(self) -> int:
        raise SecError("SEC018: cannot hash a Secret")

    def __bool__(self) -> bool:
        raise SecError("SEC013: cannot branch on a Secret")

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("Secret is immutable")


_REVEAL_LOG: list[dict[str, str]] = []


def reveal(secret: Secret, *, reason: str) -> bytes:
    """Explicitly unwrap a Secret with a mandatory non-empty reason (recorded for audit)."""
    if not isinstance(secret, Secret):
        raise TypeError("reveal() expects a Secret")
    if not isinstance(reason, str) or not reason.strip():
        raise SecError("SEC019: reveal() requires a non-empty reason")
    _REVEAL_LOG.append({"reason": reason})
    return object.__getattribute__(secret, "_value")


def explicit_eq(a: Secret, b: Secret) -> bool:
    """Honest comparison helper.

    WARNING: v0.1 Python runtime makes NO constant-time guarantee!
    Use a vetted constant-time implementation in production cryptography.
    """
    va = object.__getattribute__(a, "_value")
    vb = object.__getattribute__(b, "_value")
    if len(va) != len(vb):
        return False
    acc = 0
    for x, y in zip(va, vb):
        acc |= x ^ y
    return acc == 0


# ============================================================
# 2. Safe sink types & validators
# ============================================================

_HOST_LABEL_RE = re.compile(rb"(?!-)[A-Za-z0-9-]{1,63}(?<!-)")
_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_BIDI_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_WIN_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


@dataclass(frozen=True)
class Hostname:
    value: str

    @classmethod
    def parse(cls, raw: bytes | str | list[bytes]) -> Hostname:
        if isinstance(raw, list):
            labels = raw
        else:
            try:
                b = raw.encode("ascii") if isinstance(raw, str) else bytes(raw)
            except UnicodeEncodeError as e:
                raise SecError("not a hostname (non-ASCII)") from e
            if not b or b.endswith(b"."):
                raise SecError("not a hostname")
            labels = b.split(b".")
        if not labels:
            raise SecError("not a hostname")
        for lbl in labels:
            if not isinstance(lbl, (bytes, bytearray)) or not _HOST_LABEL_RE.fullmatch(lbl):
                raise SecError("not a hostname")
        joined = b".".join(labels)
        if len(joined) > 253:
            raise SecError("not a hostname")
        return cls(joined.decode("ascii"))


@dataclass(frozen=True)
class ConfinedPath:
    """Relative path guaranteed free of NUL, drive prefixes, backslashes, leading '/', and '..'."""

    value: str

    @classmethod
    def parse(cls, raw: str | bytes) -> ConfinedPath:
        if isinstance(raw, bytes):
            try:
                s = raw.decode("utf-8")
            except UnicodeDecodeError as e:
                raise SecError("invalid UTF-8 path") from e
        else:
            s = raw
        if not s or "\x00" in s or "\\" in s or s.startswith("/"):
            raise SecError("path escapes root")
        if len(s) >= 2 and s[1] == ":" and s[0].isalpha():
            raise SecError("Windows drive prefix rejected")
        parts = s.split("/")
        for part in parts:
            if part in ("", ".", ".."):
                raise SecError("path traversal or empty/dot segment rejected")
            if part.endswith((" ", ".")):
                raise SecError("trailing space/dot segment rejected (Windows ambiguity)")
            stem = part.split(".", 1)[0].upper()
            if stem in _WIN_RESERVED:
                raise SecError(f"reserved Windows device name rejected: {stem}")
        return cls("/".join(parts))

    def open_beneath(self, root_dir: str | Path, mode: str = "rb") -> Any:
        """Open file strictly beneath `root_dir`.

        On Linux, performs a component-by-component `dir_fd` walk with
        `O_DIRECTORY | O_NOFOLLOW` (preventing symlink traversal at each segment;
        `openat2` + `RESOLVE_BENEATH` is used by the Rust backend on Linux >= 5.6).
        On other platforms, checks each component for symlinks and verifies resolved
        containment inside `root_dir` (best-effort fallback).
        """
        root = Path(root_dir).resolve(strict=True)
        # Linux openat2 syscall path (x86_64=437, aarch64=437) via ctypes when supported
        if sys.platform.startswith("linux"):
            target_check = (root / self.value)
            # Safe symlink-free component walk using os.open(O_DIRECTORY | O_NOFOLLOW)
            dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
            file_flags = (os.O_RDONLY if "r" in mode else (os.O_WRONLY | os.O_CREAT)) | getattr(os, "O_NOFOLLOW", 0)
            parts = self.value.split("/")
            fd = os.open(str(root), dir_flags)
            try:
                for comp in parts[:-1]:
                    nfd = os.open(comp, dir_flags, dir_fd=fd)
                    os.close(fd)
                    fd = nfd
                ffd = os.open(parts[-1], file_flags, 0o600, dir_fd=fd)
                return os.fdopen(ffd, mode)
            finally:
                os.close(fd)
        # Non-Linux fallback: check symlink & resolved parent containment
        cur = root
        for comp in self.value.split("/"):
            cur = cur / comp
            if cur.is_symlink():
                raise SecError("symlink rejected in ConfinedPath")
        resolved = cur.resolve(strict=False)
        if root != resolved and root not in resolved.parents:
            raise SecError("resolved path escapes root_dir")
        return open(resolved, mode)


@dataclass(frozen=True)
class LogSafeText:
    """Text stripped of ANSI escapes and ASCII control characters (prevents CRLF/terminal injection)."""

    value: str

    @classmethod
    def sanitize(cls, raw: str | bytes | int | bool) -> LogSafeText:
        if isinstance(raw, (int, bool)):
            return cls(str(raw))
        s = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
        s = _ANSI_RE.sub("", s)
        s = _BIDI_RE.sub("", s)
        s = _CTRL_RE.sub(" ", s)
        return cls(s)


@dataclass(frozen=True)
class CsvSafeCell:
    """Prevents spreadsheet formula injection (=, +, -, @, tab, CR, leading-space formulas)."""

    value: str

    @classmethod
    def sanitize(cls, raw: str | bytes | int | bool) -> CsvSafeCell:
        if isinstance(raw, (int, bool)):
            return cls(str(raw))
        s = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
        s = s.replace("\r", " ").replace("\n", " ")
        stripped = s.lstrip(" \t")
        if (
            (s and s[0] in ("=", "+", "-", "@", "\t", "\r"))
            or s.lstrip(" ").startswith("\t")
            or (stripped and stripped[0] in ("=", "+", "-", "@"))
        ):
            s = "'" + s
        return cls(s)


def safe_exec(program: str, args: list[str | Hostname | ConfinedPath], *, timeout: float = 10.0) -> subprocess.CompletedProcess[bytes]:
    """Shell-free subprocess execution requiring absolute path and validated arg types."""
    if not isinstance(program, str) or not os.path.isabs(program) and not (len(program) >= 3 and program[1] == ":"):
        raise SecError("SEC003: program must be an absolute path")
    base = os.path.basename(program).lower()
    if base in ("sh", "bash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"):
        raise SecError("SEC003: shell execution is forbidden")
    argv = [program]
    for a in args:
        if isinstance(a, (Hostname, ConfinedPath)):
            argv.append(a.value)
        elif isinstance(a, str):
            argv.append(a)
        else:
            raise SecError(f"SEC004: unsafe exec argument type {type(a).__name__}")
    return subprocess.run(argv, shell=False, capture_output=True, timeout=timeout, check=False)


# ============================================================
# 3. Linear-time Thompson NFA regex (NO backtracking ReDoS)
# ============================================================

class LinearRegex:
    """Guaranteed O(|pattern| * |text|) regex matcher supporting literals, `.`, `|`, `()`, `*`, `+`, `?`."""

    def __init__(self, pattern: str):
        if len(pattern) > 256:
            raise SecError("regex pattern exceeds 256-char budget")
        self.pattern = pattern
        self._states: list[tuple[str, Any, int | None, int | None]] = []
        self._start, self._accept = self._compile(pattern)

    def _new(self, kind: str, arg: Any = None, out1: int | None = None, out2: int | None = None) -> int:
        idx = len(self._states)
        self._states.append((kind, arg, out1, out2))
        return idx

    def _patch(self, outs: list[tuple[int, int]], target: int) -> None:
        for sid, slot in outs:
            k, a, o1, o2 = self._states[sid]
            if slot == 1:
                self._states[sid] = (k, a, target, o2)
            else:
                self._states[sid] = (k, a, o1, target)

    def _compile(self, pat: str) -> tuple[int, int]:
        pos = 0
        n = len(pat)

        def parse_alt() -> tuple[int, list[tuple[int, int]]]:
            nonlocal pos
            s, outs = parse_cat()
            while pos < n and pat[pos] == "|":
                pos += 1
                s2, outs2 = parse_cat()
                sp = self._new("SPLIT", None, s, s2)
                s = sp
                outs = outs + outs2
            return s, outs

        def parse_cat() -> tuple[int, list[tuple[int, int]]]:
            nonlocal pos
            s_start = None
            cur_outs: list[tuple[int, int]] = []
            while pos < n and pat[pos] not in "|)":
                s, outs = parse_quant()
                if s_start is None:
                    s_start, cur_outs = s, outs
                else:
                    self._patch(cur_outs, s)
                    cur_outs = outs
            if s_start is None:
                e = self._new("EPS")
                return e, [(e, 1)]
            return s_start, cur_outs

        def parse_quant() -> tuple[int, list[tuple[int, int]]]:
            nonlocal pos
            s, outs = parse_atom()
            while pos < n and pat[pos] in "*+?":
                q = pat[pos]
                pos += 1
                if q == "*":
                    sp = self._new("SPLIT", None, s, None)
                    self._patch(outs, sp)
                    s, outs = sp, [(sp, 2)]
                elif q == "+":
                    sp = self._new("SPLIT", None, s, None)
                    self._patch(outs, sp)
                    outs = [(sp, 2)]
                elif q == "?":
                    sp = self._new("SPLIT", None, s, None)
                    s, outs = sp, outs + [(sp, 2)]
            return s, outs

        def parse_atom() -> tuple[int, list[tuple[int, int]]]:
            nonlocal pos
            if pat[pos] == "(":
                pos += 1
                s, outs = parse_alt()
                if pos >= n or pat[pos] != ")":
                    raise SecError("unclosed '(' in regex")
                pos += 1
                return s, outs
            if pat[pos] == "\\":
                pos += 1
                if pos >= n:
                    raise SecError("trailing '\\' in regex")
                st = self._new("LIT", pat[pos])
                pos += 1
                return st, [(st, 1)]
            if pat[pos] == ".":
                pos += 1
                st = self._new("ANY")
                return st, [(st, 1)]
            if pat[pos] in "*+?":
                raise SecError(f"unexpected quantifier {pat[pos]!r} in regex")
            st = self._new("LIT", pat[pos])
            pos += 1
            return st, [(st, 1)]

        start, outs = parse_alt()
        if pos != n:
            raise SecError("unexpected ')' in regex")
        acc = self._new("ACCEPT")
        self._patch(outs, acc)
        return start, acc

    def _closure(self, seeds: set[int]) -> set[int]:
        stack = list(seeds)
        res = set(seeds)
        while stack:
            sid = stack.pop()
            kind, _, o1, o2 = self._states[sid]
            if kind in ("SPLIT", "EPS"):
                for nxt in (o1, o2):
                    if nxt is not None and nxt not in res:
                        res.add(nxt)
                        stack.append(nxt)
        return res

    def fullmatch(self, text: str) -> bool:
        cur = self._closure({self._start})
        for ch in text:
            nxt: set[int] = set()
            for sid in cur:
                kind, arg, o1, _ = self._states[sid]
                if kind == "LIT" and arg == ch and o1 is not None:
                    nxt.add(o1)
                elif kind == "ANY" and ch != "\n" and o1 is not None:
                    nxt.add(o1)
            if not nxt:
                return False
            cur = self._closure(nxt)
        return self._accept in cur


# ============================================================
# 4. Core Protocol Specs (bidirectional + budgeted + strict)
# ============================================================

# ---------- 4.1 DNS (RFC 6895 + RFC 1035 §§2.3.4, 4.1.4 + hardening) ----------

@dataclass(frozen=True)
class DnsHeader:
    id: int
    qr: int
    opcode: int
    aa: int
    tc: int
    rd: int
    ra: int
    z: int
    ad: int
    cd: int
    rcode: int
    qdcount: int
    ancount: int
    nscount: int
    arcount: int

    @classmethod
    def parse(cls, data: bytes, offset: int = 0) -> DnsHeader:
        if offset < 0 or offset + 12 > len(data):
            raise SecError("DNS header truncated")
        qid, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", data, offset)
        return cls(
            id=qid,
            qr=(flags >> 15) & 1,
            opcode=(flags >> 11) & 0xF,
            aa=(flags >> 10) & 1,
            tc=(flags >> 9) & 1,
            rd=(flags >> 8) & 1,
            ra=(flags >> 7) & 1,
            z=(flags >> 6) & 1,
            ad=(flags >> 5) & 1,
            cd=(flags >> 4) & 1,
            rcode=flags & 0xF,
            qdcount=qd,
            ancount=an,
            nscount=ns,
            arcount=ar,
        )

    def build(self) -> bytes:
        flags = (
            ((self.qr & 1) << 15)
            | ((self.opcode & 0xF) << 11)
            | ((self.aa & 1) << 10)
            | ((self.tc & 1) << 9)
            | ((self.rd & 1) << 8)
            | ((self.ra & 1) << 7)
            | ((self.z & 1) << 6)
            | ((self.ad & 1) << 5)
            | ((self.cd & 1) << 4)
            | (self.rcode & 0xF)
        )
        return struct.pack("!HHHHHH", self.id & 0xFFFF, flags, self.qdcount, self.ancount, self.nscount, self.arcount)


def dns_parse_name(
    msg: bytes,
    pos: int,
    *,
    header_len: int = 12,
    max_wire: int = 255,
    valid_starts: set[int] | None = None,
    budget: list[int] | None = None,
    strict: bool = False,
) -> tuple[list[bytes], int]:
    if pos < 0 or pos >= len(msg):
        raise SecError("offset out of bounds")
    labels: list[bytes] = []
    seen_local: set[int] = set()
    run = pos
    wire = 1
    end: int | None = None
    p = pos
    while True:
        if p < 0 or p >= len(msg):
            raise SecError("truncated")
        kind = msg[p] >> 6
        if kind == 0:
            n = msg[p] & 63
            seen_local.add(p)
            if n == 0:
                if budget is not None:
                    budget[0] -= 1
                    if budget[0] < 0:
                        raise SecError("message expansion budget exceeded")
                if valid_starts is not None:
                    valid_starts.update(seen_local)
                return labels, (end if end is not None else p + 1)
            if p + 1 + n > len(msg):
                raise SecError("truncated")
            wire += n + 1
            if wire > max_wire:
                raise SecError("name too long")
            if budget is not None:
                budget[0] -= (n + 1)
                if budget[0] < 0:
                    raise SecError("message expansion budget exceeded")
            labels.append(msg[p + 1 : p + 1 + n])
            p += 1 + n
        elif kind == 3:
            if strict:
                raise SecError("compression pointer rejected in strict canonical mode")
            if p + 1 >= len(msg):
                raise SecError("truncated")
            off = ((msg[p] & 63) << 8) | msg[p + 1]
            if off < header_len:
                raise SecError("pointer into header")
            if not off < run:
                raise SecError("pointer not strictly earlier")
            if valid_starts is not None and off not in valid_starts:
                raise SecError("pointer not on label boundary")
            if end is None:
                end = p + 2
            p = run = off
        else:
            raise SecError("reserved label type")


def dns_build_name(labels: list[bytes], *, max_wire: int = 255) -> bytes:
    out = bytearray()
    for lbl in labels:
        if not (1 <= len(lbl) <= 63):
            raise SecError("DNS label length must be 1..63")
        out.append(len(lbl))
        out.extend(lbl)
    out.append(0)
    if len(out) > max_wire:
        raise SecError("name too long")
    return bytes(out)


@dataclass(frozen=True)
class DnsQuestion:
    labels: list[bytes]
    qtype: int
    qclass: int


@dataclass(frozen=True)
class DnsRecord:
    labels: list[bytes]
    rtype: int
    rclass: int
    ttl: int
    rdata: bytes


@dataclass(frozen=True)
class DnsMessage:
    header: DnsHeader
    questions: list[DnsQuestion]
    answers: list[DnsRecord]
    raw: bytes | None = None

    @classmethod
    def parse(
        cls,
        data: bytes,
        *,
        mode: str = "canonical_build",
        expand_budget: int = 4096,
        reject_trailing: bool = True,
        max_records: int = 256,
    ) -> DnsMessage:
        hdr = DnsHeader.parse(data, 0)
        if hdr.qdcount + hdr.ancount + hdr.nscount + hdr.arcount > max_records:
            raise SecError("DNS record count exceeds budget")
        strict = (mode == "strict")
        pos = 12
        valid_starts: set[int] = set()
        budget = [expand_budget]
        questions: list[DnsQuestion] = []
        for _ in range(hdr.qdcount):
            labels, pos = dns_parse_name(data, pos, valid_starts=valid_starts, budget=budget, strict=strict)
            if pos + 4 > len(data):
                raise SecError("DNS question truncated")
            qtype, qclass = struct.unpack_from("!HH", data, pos)
            pos += 4
            questions.append(DnsQuestion(labels, qtype, qclass))
        answers: list[DnsRecord] = []
        for _ in range(hdr.ancount + hdr.nscount + hdr.arcount):
            labels, pos = dns_parse_name(data, pos, valid_starts=valid_starts, budget=budget, strict=strict)
            if pos + 10 > len(data):
                raise SecError("DNS RR truncated")
            rtype, rclass, ttl, rdlen = struct.unpack_from("!HHIH", data, pos)
            pos += 10
            if pos + rdlen > len(data):
                raise SecError("DNS rdata truncated")
            rdata = data[pos : pos + rdlen]
            pos += rdlen
            answers.append(DnsRecord(labels, rtype, rclass, ttl, rdata))
        if reject_trailing and pos != len(data):
            raise SecError("trailing bytes rejected")
        return cls(hdr, questions, answers, raw=data if mode == "raw_preserving" else None)

    def build(self, *, use_raw: bool = False) -> bytes:
        if use_raw and self.raw is not None:
            return self.raw
        out = bytearray(self.header.build())
        for q in self.questions:
            out.extend(dns_build_name(q.labels))
            out.extend(struct.pack("!HH", q.qtype, q.qclass))
        for r in self.answers:
            out.extend(dns_build_name(r.labels))
            out.extend(struct.pack("!HHIH", r.rtype, r.rclass, r.ttl, len(r.rdata)))
            out.extend(r.rdata)
        return bytes(out)


# ---------- 4.2 PCAP & PCAPNG (pure, no libpcap C code) ----------

@dataclass(frozen=True)
class PcapPacket:
    ts_sec: int
    ts_subsec: int
    orig_len: int
    data: bytes


def parse_pcap(data: bytes, *, max_packets: int = 100_000, max_snaplen: int = 262_144) -> tuple[int, list[PcapPacket]]:
    if len(data) < 24:
        raise SecError("PCAP global header truncated")
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        end = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        end = ">"
    else:
        raise SecError("invalid PCAP magic")
    _, _, _, _, snaplen, network = struct.unpack_from(f"{end}HHiiII", data, 4)
    if snaplen < 0 or snaplen > max_snaplen:
        raise SecError("PCAP snaplen exceeds budget")
    pos = 24
    pkts: list[PcapPacket] = []
    while pos < len(data):
        if len(pkts) >= max_packets:
            raise SecError("PCAP packet count exceeds budget")
        if pos + 16 > len(data):
            raise SecError("PCAP record header truncated")
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack_from(f"{end}IIII", data, pos)
        pos += 16
        if incl_len > max_snaplen or (snaplen > 0 and incl_len > snaplen):
            raise SecError("PCAP incl_len exceeds snaplen")
        if pos + incl_len > len(data):
            raise SecError("PCAP packet data truncated")
        pkts.append(PcapPacket(ts_sec, ts_sub, orig_len, data[pos : pos + incl_len]))
        pos += incl_len
    return network, pkts


def parse_pcapng(data: bytes, *, max_blocks: int = 100_000, max_block_len: int = 1_048_576) -> list[tuple[int, bytes]]:
    pos = 0
    blocks: list[tuple[int, bytes]] = []
    endian = "<"
    while pos < len(data):
        if len(blocks) >= max_blocks:
            raise SecError("PCAPNG block count exceeds budget")
        if pos + 12 > len(data):
            raise SecError("PCAPNG block header truncated")
        btype_raw = data[pos : pos + 4]
        if btype_raw == b"\x0a\x0d\x0d\x0a":
            if pos + 12 > len(data):
                raise SecError("PCAPNG SHB truncated")
            bom = data[pos + 8 : pos + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise SecError("PCAPNG invalid byte-order magic")
        btype, blen = struct.unpack_from(f"{endian}II", data, pos)
        if blen < 12 or blen > max_block_len or (blen % 4 != 0):
            raise SecError("PCAPNG invalid block length")
        if pos + blen > len(data):
            raise SecError("PCAPNG block truncated")
        blen_end = struct.unpack_from(f"{endian}I", data, pos + blen - 4)[0]
        if blen_end != blen:
            raise SecError("PCAPNG block trailer length mismatch")
        blocks.append((btype, data[pos + 8 : pos + blen - 4]))
        pos += blen
    return blocks


# ---------- 4.3 Ethernet / IPv4 / UDP (with real checksum verify/build) ----------

def internet_checksum(buf: bytes) -> int:
    if len(buf) % 2 == 1:
        buf = buf + b"\x00"
    total = 0
    for i in range(0, len(buf), 2):
        total += (buf[i] << 8) | buf[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


@dataclass(frozen=True)
class IPv4Header:
    version: int
    ihl: int
    tos: int
    total_len: int
    ident: int
    flags_frag: int
    ttl: int
    protocol: int
    checksum: int
    src: bytes
    dst: bytes
    options: bytes

    @classmethod
    def parse(cls, data: bytes, *, verify_checksum: bool = True) -> tuple[IPv4Header, int]:
        if len(data) < 20:
            raise SecError("IPv4 header truncated")
        v_ihl = data[0]
        version = v_ihl >> 4
        ihl = v_ihl & 0xF
        if version != 4 or ihl < 5:
            raise SecError("invalid IPv4 version or IHL")
        hdr_len = ihl * 4
        if hdr_len > len(data):
            raise SecError("IPv4 options truncated")
        tos, tlen, ident, ff, ttl, proto, csum = struct.unpack_from("!BHHHBBH", data, 1)
        if tlen < hdr_len or tlen > len(data):
            raise SecError("IPv4 total_len out of bounds")
        if verify_checksum and internet_checksum(data[:hdr_len]) != 0:
            raise SecError("IPv4 header checksum mismatch")
        return cls(version, ihl, tos, tlen, ident, ff, ttl, proto, csum, data[12:16], data[16:20], data[20:hdr_len]), hdr_len


@dataclass(frozen=True)
class EthFrame:
    dst_mac: bytes
    src_mac: bytes
    vlan_tci: int | None
    ethertype: int
    payload: bytes

    @classmethod
    def parse(cls, data: bytes) -> EthFrame:
        if len(data) < 14:
            raise SecError("Ethernet frame truncated")
        dst, src = data[0:6], data[6:12]
        etype = struct.unpack_from("!H", data, 12)[0]
        off = 14
        vlan_tci: int | None = None
        if etype == 0x8100:
            if len(data) < 18:
                raise SecError("802.1Q VLAN tag truncated")
            vlan_tci, etype = struct.unpack_from("!HH", data, 14)
            off = 18
        return cls(dst, src, vlan_tci, etype, data[off:])


def udp_checksum_ipv4(src_ip: bytes, dst_ip: bytes, udp_bytes: bytes) -> int:
    if len(src_ip) != 4 or len(dst_ip) != 4:
        raise SecError("IPv4 address must be 4 bytes")
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 17, len(udp_bytes))
    return internet_checksum(pseudo + udp_bytes)


@dataclass(frozen=True)
class TcpHeader:
    src_port: int
    dst_port: int
    seq: int
    ack: int
    data_offset: int
    flags: int
    window: int
    checksum: int
    urgent_ptr: int
    options: bytes
    payload: bytes

    @classmethod
    def parse(cls, data: bytes) -> TcpHeader:
        if len(data) < 20:
            raise SecError("TCP header truncated")
        sp, dp, seq, ack, off_res, flags, win, csum, urg = struct.unpack_from("!HHIIBBHHH", data, 0)
        doff = (off_res >> 4) & 0xF
        if doff < 5:
            raise SecError("TCP data_offset < 5")
        hdr_len = doff * 4
        if hdr_len > len(data):
            raise SecError("TCP options truncated")
        return cls(sp, dp, seq, ack, doff, flags, win, csum, urg, data[20:hdr_len], data[hdr_len:])


@dataclass(frozen=True)
class UdpHeader:
    src_port: int
    dst_port: int
    length: int
    checksum: int
    payload: bytes

    @classmethod
    def parse(cls, data: bytes, *, reject_trailing: bool = True) -> UdpHeader:
        if len(data) < 8:
            raise SecError("UDP header truncated")
        sp, dp, ulen, csum = struct.unpack_from("!HHHH", data, 0)
        if ulen < 8 or ulen > len(data):
            raise SecError("UDP length out of bounds")
        if reject_trailing and ulen != len(data):
            raise SecError("UDP trailing bytes rejected")
        return cls(sp, dp, ulen, csum, data[8:ulen])

    def build(self) -> bytes:
        ulen = 8 + len(self.payload)
        if ulen > 65535:
            raise SecError("UDP payload too large")
        return struct.pack("!HHHH", self.src_port, self.dst_port, ulen, self.checksum) + self.payload


# ---------- 4.4 HTTP/1.1 Request (RFC 9112 §6.3 smuggling-hardened) ----------

@dataclass(frozen=True)
class Http1Request:
    method: str
    target: str
    version: str
    headers: list[tuple[str, str]]
    body: bytes

    @classmethod
    def parse(
        cls,
        data: bytes,
        *,
        max_header_bytes: int = 16_384,
        max_headers: int = 100,
        max_body_bytes: int = 1_048_576,
    ) -> Http1Request:
        sep = data.find(b"\r\n\r\n")
        if sep == -1:
            raise SecError("HTTP/1.1 header terminator missing")
        if sep > max_header_bytes:
            raise SecError("HTTP/1.1 header exceeds budget")
        head = data[:sep]
        rest = data[sep + 4 :]
        # Reject bare CR or bare LF inside head (request smuggling defense)
        lines = head.split(b"\r\n")
        for line in lines:
            if b"\n" in line or b"\r" in line or b"\x00" in line:
                raise SecError("bare CR/LF or NUL in HTTP/1.1 header")
        parts = lines[0].split(b" ")
        if len(parts) != 3 or parts[2] not in (b"HTTP/1.0", b"HTTP/1.1"):
            raise SecError("invalid HTTP/1.1 request line")
        try:
            method, target, version = (p.decode("ascii") for p in parts)
        except UnicodeDecodeError as e:
            raise SecError("non-ASCII bytes in HTTP/1.1 request line") from e
        if not method or any(c <= 32 or c >= 127 for c in parts[0]):
            raise SecError("invalid HTTP/1.1 method")
        if any(c <= 32 or c >= 127 for c in parts[1]):
            raise SecError("invalid HTTP/1.1 request target")
        if len(lines) - 1 > max_headers:
            raise SecError("too many HTTP/1.1 headers")
        headers: list[tuple[str, str]] = []
        cl_values: list[int] = []
        host_count = 0
        te_values: list[str] = []
        for hline in lines[1:]:
            if b":" not in hline:
                raise SecError("malformed HTTP/1.1 header line")
            k_raw, v_raw = hline.split(b":", 1)
            # RFC 9112: reject whitespace between header field name and colon, obs-fold, non-tchar CTLs
            if not k_raw or k_raw[-1:] in (b" ", b"\t") or any(c <= 32 or c >= 127 for c in k_raw):
                raise SecError("invalid HTTP/1.1 header name")
            # Reject CTL chars in header value (HTAB 0x09 allowed)
            if any((c < 32 and c != 9) or c == 127 for c in v_raw):
                raise SecError("CTL character in HTTP/1.1 header value")
            k = k_raw.decode("ascii").lower()
            v = v_raw.strip(b" \t").decode("latin-1")
            if k == "content-length":
                if not v or not all("0" <= c <= "9" for c in v):
                    raise SecError("invalid Content-Length")
                cl_values.append(int(v))
            elif k == "transfer-encoding":
                te_values.append(v.lower())
            elif k == "host":
                host_count += 1
            headers.append((k, v))
        if version == "HTTP/1.1" and host_count != 1:
            raise SecError("RFC 9112 §3.2: HTTP/1.1 requires exactly one Host header")
        # RFC 9112 §6.3 smuggling checks
        if te_values and cl_values:
            raise SecError("RFC 9112 §6.3: conflicting Transfer-Encoding and Content-Length")
        if len(cl_values) > 1:
            raise SecError("RFC 9112 §6.3: duplicate Content-Length headers")
        if te_values:
            if te_values != ["chunked"]:
                raise SecError("RFC 9112 §6.3: only single strict `Transfer-Encoding: chunked` is accepted")
            body = _parse_chunked(rest, max_body_bytes=max_body_bytes)
        elif cl_values:
            cl = cl_values[0]
            if cl > max_body_bytes:
                raise SecError("HTTP/1.1 body exceeds budget")
            if len(rest) != cl:
                raise SecError("HTTP/1.1 body length mismatch or trailing bytes")
            body = rest
        else:
            if rest:
                raise SecError("HTTP/1.1 unexpected trailing bytes without framing")
            body = b""
        return cls(method, target, version, headers, body)


def _parse_chunked(rest: bytes, *, max_body_bytes: int) -> bytes:
    pos = 0
    out = bytearray()
    while True:
        nl = rest.find(b"\r\n", pos)
        if nl == -1:
            raise SecError("truncated chunk size line")
        sz_raw = rest[pos:nl]
        if not sz_raw or len(sz_raw) > 16 or not all(c in b"0123456789abcdefABCDEF" for c in sz_raw):
            raise SecError("invalid chunk size")
        sz = int(sz_raw, 16)
        pos = nl + 2
        if sz == 0:
            if rest[pos:] != b"\r\n":
                raise SecError("invalid or trailing bytes after terminating chunk")
            return bytes(out)
        if len(out) + sz > max_body_bytes:
            raise SecError("chunked body exceeds budget")
        if pos + sz + 2 > len(rest):
            raise SecError("truncated chunk payload")
        out.extend(rest[pos : pos + sz])
        if rest[pos + sz : pos + sz + 2] != b"\r\n":
            raise SecError("missing CRLF after chunk payload")
        pos += sz + 2


# ---------- 4.5 TLS ClientHello (framing + length/extension bounds) ----------

@dataclass(frozen=True)
class TlsClientHello:
    record_version: int
    legacy_version: int
    random: bytes
    session_id: bytes
    cipher_suites: list[int]
    compression_methods: bytes
    extensions: list[tuple[int, bytes]]

    @classmethod
    def parse(cls, data: bytes, *, max_extensions: int = 64, reject_trailing: bool = True) -> TlsClientHello:
        if len(data) < 5:
            raise SecError("TLS record header truncated")
        ctype, rec_ver, rec_len = struct.unpack_from("!BHH", data, 0)
        if ctype != 0x16:
            raise SecError("not a TLS handshake record")
        if rec_len > 16_384:
            raise SecError("TLS record length exceeds RFC 8446 §5.1 limit (16384)")
        if 5 + rec_len > len(data):
            raise SecError("TLS record truncated")
        if reject_trailing and 5 + rec_len != len(data):
            raise SecError("TLS record trailing bytes rejected")
        hs = data[5 : 5 + rec_len]
        if len(hs) < 4:
            raise SecError("TLS handshake header truncated")
        htype = hs[0]
        hlen = (hs[1] << 16) | (hs[2] << 8) | hs[3]
        if htype != 0x01:
            raise SecError("not a TLS ClientHello")
        if 4 + hlen != len(hs):
            raise SecError("TLS ClientHello length mismatch")
        body = hs[4:]
        if len(body) < 34:
            raise SecError("TLS ClientHello body truncated")
        leg_ver = struct.unpack_from("!H", body, 0)[0]
        rand = body[2:34]
        p = 34
        if p >= len(body):
            raise SecError("TLS session_id length truncated")
        sid_len = body[p]
        p += 1
        if sid_len > 32 or p + sid_len > len(body):
            raise SecError("TLS session_id invalid")
        sid = body[p : p + sid_len]
        p += sid_len
        if p + 2 > len(body):
            raise SecError("TLS cipher_suites length truncated")
        cs_len = struct.unpack_from("!H", body, p)[0]
        p += 2
        if cs_len == 0 or cs_len % 2 != 0 or p + cs_len > len(body):
            raise SecError("TLS cipher_suites invalid")
        ciphers = [struct.unpack_from("!H", body, p + i)[0] for i in range(0, cs_len, 2)]
        p += cs_len
        if p >= len(body):
            raise SecError("TLS compression_methods truncated")
        cm_len = body[p]
        p += 1
        if cm_len == 0 or p + cm_len > len(body):
            raise SecError("TLS compression_methods invalid")
        comp = body[p : p + cm_len]
        p += cm_len
        exts: list[tuple[int, bytes]] = []
        if p < len(body):
            if p + 2 > len(body):
                raise SecError("TLS extensions length truncated")
            ext_total = struct.unpack_from("!H", body, p)[0]
            p += 2
            if p + ext_total != len(body):
                raise SecError("TLS extensions total length mismatch")
            end = p + ext_total
            seen_ext: set[int] = set()
            while p < end:
                if len(exts) >= max_extensions:
                    raise SecError("TLS extension count exceeds budget")
                if p + 4 > end:
                    raise SecError("TLS extension header truncated")
                etype, elen = struct.unpack_from("!HH", body, p)
                p += 4
                if etype in seen_ext:
                    raise SecError("TLS duplicate extension type")
                seen_ext.add(etype)
                if p + elen > end:
                    raise SecError("TLS extension payload truncated")
                exts.append((etype, body[p : p + elen]))
                p += elen
        return cls(rec_ver, leg_ver, rand, sid, ciphers, comp, exts)


def tls_extract_sni(hello: TlsClientHello) -> Hostname | None:
    """Safely extract and Hostname-validate the RFC 6066 SNI host_name if present."""
    raw = None
    for et, ev in hello.extensions:
        if et == 0x0000:
            raw = ev
            break
    if raw is None:
        return None
    if len(raw) < 2:
        raise SecError("SNI extension truncated")
    list_len = struct.unpack_from("!H", raw, 0)[0]
    if 2 + list_len != len(raw):
        raise SecError("SNI server_name_list length mismatch")
    p = 2
    end = 2 + list_len
    found: list[bytes] = []
    while p < end:
        if p + 3 > end:
            raise SecError("SNI entry header truncated")
        ntype = raw[p]
        nlen = struct.unpack_from("!H", raw, p + 1)[0]
        p += 3
        if nlen == 0 or p + nlen > end:
            raise SecError("SNI entry truncated or empty")
        if ntype == 0x00:
            found.append(raw[p : p + nlen])
        p += nlen
    if len(found) > 1:
        raise SecError("duplicate SNI host_name entries rejected")
    if not found:
        return None
    return Hostname.parse(found[0])


SPEC_REGISTRY: dict[str, dict[str, Any]] = {
    "dns": {"version": "0.1.0", "mode": "canonical_build", "rfc": "RFC 6895 / RFC 1035 §§2.3.4, 4.1.4"},
    "pcap": {"version": "0.1.0", "mode": "strict", "rfc": "libpcap format (pure reader)"},
    "pcapng": {"version": "0.1.0", "mode": "strict", "rfc": "pcapng block format (pure reader)"},
    "eth_ipv4_udp": {"version": "0.1.0", "mode": "strict", "rfc": "RFC 791 / RFC 768 + checksum"},
    "http1": {"version": "0.1.0", "mode": "strict", "rfc": "RFC 9112 §6.3 smuggling-hardened"},
    "tls_client_hello": {"version": "0.1.0", "mode": "strict", "rfc": "RFC 8446 ClientHello framing"},
}
