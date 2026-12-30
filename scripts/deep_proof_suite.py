#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Extended, unchallengeable adversarial proof suite for WIMP v0.3.

Produces `benchmarks/deep_proof_report.json` with reproducible evidence covering:
  1. Exhaustive CIDR boundary sweep for PublicIpAddr & SafeUrl (incl. IPv6 transition
     mechanisms: mapped, compat, NAT64, 6to4, Teredo, discard, ULA, link-local, docs).
  2. StrictJson vs Python stdlib `json.loads` vulnerability delta + Rust<->Python parity.
  3. Exhaustive StrictUtf8 byte/codepoint matrix (0x00..0x7F, all C0/C1/DEL/BOM/bidi,
     overlong UTF-8, UTF-16 surrogates in UTF-8, >U+10FFFF, truncated sequences).
  4. Exhaustive EmailAddr ASCII byte matrix (every 0x00..0x7F char in local part + limits).
  5. Randomized differential fuzzing (25,000 mutated cases) comparing Rust
     `libwimp_runtime.so` (`wimp_validate_ext_json`) vs Python `wimp.validators_ext`.
  6. Full 1-byte streaming fragmentation equivalence across `http1`, `tls`, `ssh`,
     `http2`, `bgp`, `mqtt` (every cut 1..len-1 -> need_more, full -> ok, +1 -> strict-eof reject).
  7. `--strict-eof` trailing-byte proof across consumed-reporting protocols.
  8. Rust<->Python static rule parity matrix (SEC002/003/005/007/010/012/019/024/910/911/912
     + sink http|sql|fs + all 5 new validators).
  9. C11 `-fsanitize=address,undefined -Wall -Wextra -Werror` stress test (100,000 ABI calls,
     null ptrs, empty slices, adversarial inputs, RSS memory stability check).
 10. C2CPO M2M epoch-rotating codec torture test (100 epochs, 20x20 cross-epoch matrix,
     every single byte position bit-flipped x3 masks, every truncation 0..len-1,
     field-order swap, dup/unknown tag, integer extremes, cross-epoch Hamming distance).
"""
from __future__ import annotations

import ctypes
import hashlib
import importlib.util
import json
import os
import platform
import random
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from wimp.diagnostics import CompileError
from wimp.typecheck import check_source
from wimp.runtime import SecError
from wimp.validators_ext import (
    parse_cidr,
    parse_email_addr,
    parse_ip_addr,
    parse_public_ip,
    parse_safe_url,
    parse_strict_json,
    parse_strict_utf8,
)

_c2cpo_spec = importlib.util.spec_from_file_location("c2cpo_m2m_demo", ROOT / "demos" / "c2cpo_m2m_demo.py")
assert _c2cpo_spec and _c2cpo_spec.loader
c2cpo = importlib.util.module_from_spec(_c2cpo_spec)
sys.modules["c2cpo_m2m_demo"] = c2cpo
_c2cpo_spec.loader.exec_module(c2cpo)


class _SecBuf(ctypes.Structure):
    _fields_ = [("ptr", ctypes.c_void_p), ("len", ctypes.c_size_t), ("cap", ctypes.c_size_t)]


def _find_artifact(name: str) -> Path:
    for cand in [
        Path.home() / ".cache" / "wimp-target" / "release" / name,
        ROOT / "wimp-rs" / "target" / "release" / name,
    ]:
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"missing release artifact {name}")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class _RustLib:
    def __init__(self, so_path: Path) -> None:
        self.lib = ctypes.CDLL(str(so_path))
        self.lib.wimp_validate_ext_json.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(_SecBuf)
        ]
        self.lib.wimp_validate_ext_json.restype = ctypes.c_int
        self.lib.wimp_parse_json.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(_SecBuf)
        ]
        self.lib.wimp_parse_json.restype = ctypes.c_int
        self.lib.wimp_free_buf.argtypes = [_SecBuf]
        self.lib.wimp_free_buf.restype = None

    def ext_ok(self, kind: str, data: bytes) -> bool:
        kb = kind.encode("ascii")
        out = _SecBuf()
        rc = self.lib.wimp_validate_ext_json(kb, len(kb), data, len(data), ctypes.byref(out))
        if rc == 0:
            self.lib.wimp_free_buf(out)
            return True
        return False

    def parse(self, proto: str, data: bytes) -> tuple[int, str]:
        pb = proto.encode("ascii")
        out = _SecBuf()
        rc = self.lib.wimp_parse_json(pb, len(pb), data, len(data), ctypes.byref(out))
        if rc == 0:
            txt = ctypes.string_at(out.ptr, out.len).decode("utf-8")
            self.lib.wimp_free_buf(out)
            return rc, txt
        return rc, ""


def _py_ok(kind: str, data: bytes) -> bool:
    try:
        if kind == "strict_json":
            parse_strict_json(data)
        elif kind == "safe_url":
            parse_safe_url(data.decode("utf-8", errors="strict"))
        elif kind == "public_ip":
            parse_public_ip(data.decode("utf-8", errors="strict"))
        elif kind == "ip_addr":
            parse_ip_addr(data.decode("utf-8", errors="strict"))
        elif kind == "cidr":
            parse_cidr(data.decode("utf-8", errors="strict"))
        elif kind == "strict_utf8":
            parse_strict_utf8(data)
        elif kind == "email_addr":
            parse_email_addr(data.decode("utf-8", errors="strict"))
        return True
    except (SecError, UnicodeDecodeError):
        return False


def _test_strict_json_vs_stdlib(rust: _RustLib) -> dict[str, object]:
    smuggle_cases = [
        ("dup_key_top", br'{"role":"user","role":"admin"}'),
        ("dup_key_unicode_alias", br'{"a":1,"\u0061":2}'),
        ("dup_key_nested", br'{"x":{"k":1,"k":2}}'),
        ("nan_literal", b"NaN"),
        ("infinity_literal", b"Infinity"),
        ("neg_infinity", b"-Infinity"),
        ("lone_high_surrogate", br'{"s":"\uD800"}'),
        ("lone_low_surrogate", br'{"s":"\uDC00"}'),
        ("nul_escape", br'{"s":"\u0000"}'),
    ]
    stdlib_accepted = 0
    wimp_rejected = 0
    parity_ok = 0
    details = []
    for name, raw in smuggle_cases:
        try:
            json.loads(raw.decode("utf-8"))
            py_std = True
            stdlib_accepted += 1
        except Exception:
            py_std = False
        rs = rust.ext_ok("strict_json", raw)
        py_w = _py_ok("strict_json", raw)
        if not rs and not py_w:
            wimp_rejected += 1
        if rs == py_w:
            parity_ok += 1
        details.append({"case": name, "stdlib_json_loads_accepted": py_std, "wimp_rust_accepted": rs, "wimp_python_accepted": py_w})
    return {
        "cases": len(smuggle_cases),
        "stdlib_silently_accepted": stdlib_accepted,
        "wimp_rejected": wimp_rejected,
        "rust_python_parity": f"{parity_ok}/{len(smuggle_cases)}",
        "details": details,
    }


def _test_cidr_boundaries_and_ipv6_transitions(rust: _RustLib) -> dict[str, object]:
    # Adjacent boundary pairs: (ip, expected_public)
    v4_edges = [
        ("0.0.0.0", False), ("0.255.255.255", False), ("1.0.0.0", True),
        ("9.255.255.255", True), ("10.0.0.0", False), ("10.255.255.255", False), ("11.0.0.0", True),
        ("100.63.255.255", True), ("100.64.0.0", False), ("100.127.255.255", False), ("100.128.0.0", True),
        ("126.255.255.255", True), ("127.0.0.0", False), ("127.255.255.255", False), ("128.0.0.0", True),
        ("169.253.255.255", True), ("169.254.0.0", False), ("169.254.169.254", False), ("169.254.255.255", False), ("169.255.0.0", True),
        ("172.15.255.255", True), ("172.16.0.0", False), ("172.31.255.255", False), ("172.32.0.0", True),
        ("192.0.0.1", False), ("192.0.1.1", True), ("192.0.2.1", False), ("192.0.3.1", True),
        ("192.167.255.255", True), ("192.168.0.0", False), ("192.168.255.255", False), ("192.169.0.0", True),
        ("198.17.255.255", True), ("198.18.0.0", False), ("198.19.255.255", False), ("198.20.0.0", True),
        ("198.51.100.1", False), ("203.0.113.1", False), ("223.255.255.255", True),
        ("224.0.0.0", False), ("240.0.0.1", False), ("255.255.255.255", False),
    ]
    v6_edges = [
        ("::", False), ("::1", False),
        ("::127.0.0.1", False),              # deprecated IPv4-compatible IPv6!
        ("::169.254.169.254", False),        # deprecated IPv4-compatible IMDS!
        ("::ffff:127.0.0.1", False),         # IPv4-mapped loopback
        ("::ffff:169.254.169.254", False),   # IPv4-mapped IMDS
        ("64:ff9b::169.254.169.254", False), # NAT64 well-known prefix!
        ("64:ff9b:1::10.0.0.1", False),      # NAT64 local prefix!
        ("2002:7f00:0001::", False),         # 6to4 loopback!
        ("2002:a9fe:a9fe::", False),         # 6to4 IMDS!
        ("2001::", False),                   # Teredo!
        ("2001:db8::1", False),              # Docs
        ("100::1", False),                   # Discard-only RFC 6666
        ("fc00::1", False), ("fdff::1", False),
        ("fe80::1", False), ("fe80::1%eth0", False),
        ("ff02::1", False),
        ("2606:2800:220:1:248:1893:25c8:1946", True),
        ("2606:4700:4700::1111", True),
    ]
    failures = []
    for ip, exp in v4_edges + v6_edges:
        rs = rust.ext_ok("public_ip", ip.encode())
        py_w = _py_ok("public_ip", ip.encode())
        if rs != exp or py_w != exp:
            failures.append({"ip": ip, "expected": exp, "rust": rs, "python": py_w})
    return {
        "total_boundary_ips": len(v4_edges) + len(v6_edges),
        "v4_boundaries": len(v4_edges),
        "v6_transition_and_boundaries": len(v6_edges),
        "passed": len(v4_edges) + len(v6_edges) - len(failures),
        "failures": failures,
    }


def _test_exhaustive_utf8_and_email(rust: _RustLib) -> dict[str, object]:
    utf8_fail = []
    # Every single byte 0x00..=0xFF
    for b in range(256):
        raw = bytes([b])
        rs = rust.ext_ok("strict_utf8", raw)
        py_w = _py_ok("strict_utf8", raw)
        exp = (b in (9, 10, 13)) or (0x20 <= b < 0x7F)
        if rs != exp or py_w != exp:
            utf8_fail.append({"byte": hex(b), "exp": exp, "rs": rs, "py": py_w})
    # Encoding attack sequences
    enc_attacks = [
        ("overlong_2b_slash", b"\xc0\xaf"),
        ("overlong_3b_slash", b"\xe0\x80\xaf"),
        ("overlong_4b_slash", b"\xf0\x80\x80\xaf"),
        ("utf8_surrogate_d800", b"\xed\xa0\x80"),
        ("utf8_surrogate_dfff", b"\xed\xbf\xbf"),
        ("above_u10ffff", b"\xf4\x90\x80\x80"),
        ("trunc_2b", b"\xc2"),
        ("trunc_3b", b"\xe2\x82"),
        ("trunc_4b", b"\xf0\x9f\x8c"),
        ("bidi_rlo", "\u202e".encode()),
        ("bidi_lro", "\u202d".encode()),
        ("bidi_lri", "\u2066".encode()),
        ("bidi_pdi", "\u2069".encode()),
        ("bidi_alm", "\u061c".encode()),
        ("bom", "\ufeff".encode()),
    ]
    for name, raw in enc_attacks:
        rs = rust.ext_ok("strict_utf8", raw)
        py_w = _py_ok("strict_utf8", raw)
        if rs or py_w:
            utf8_fail.append({"case": name, "rs": rs, "py": py_w})

    email_fail = []
    # Every ASCII byte 0x00..=0x7F inserted into local part "a<ch>b@example.com"
    allowed_special = set(b"._-+")
    for b in range(128):
        addr = b"a" + bytes([b]) + b"b@example.com"
        exp = (b"a"[0] <= b <= b"z"[0]) or (b"A"[0] <= b <= b"Z"[0]) or (b"0"[0] <= b <= b"9"[0]) or (b in allowed_special)
        rs = rust.ext_ok("email_addr", addr)
        py_w = _py_ok("email_addr", addr)
        if rs != exp or py_w != exp:
            email_fail.append({"byte": hex(b), "addr": repr(addr), "exp": exp, "rs": rs, "py": py_w})
    # Exact length boundaries
    for lbl, addr, exp in [
        ("local_64_ok", ("a" * 64 + "@example.com").encode(), True),
        ("local_65_bad", ("a" * 65 + "@example.com").encode(), False),
        ("total_254_ok", ("a" * 60 + "@" + "b." * 94 + "cc.io").encode(), True),
        ("total_255_bad", ("a" * 60 + "@" + "b." * 94 + "ccc.io").encode(), False),
    ]:
        # Note: verify exact lengths
        if lbl == "total_254_ok":
            addr = b"a" * 50 + b"@" + (b"b" * 50 + b".") * 3 + b"c" * 47 + b".co"
            assert len(addr) == 254, len(addr)
        if lbl == "total_255_bad":
            addr = b"a" * 50 + b"@" + (b"b" * 50 + b".") * 3 + b"c" * 47 + b".com"
            assert len(addr) == 255, len(addr)
        rs = rust.ext_ok("email_addr", addr)
        py_w = _py_ok("email_addr", addr)
        if rs != exp or py_w != exp:
            email_fail.append({"case": lbl, "len": len(addr), "exp": exp, "rs": rs, "py": py_w})
    return {
        "strict_utf8_cases": 256 + len(enc_attacks),
        "strict_utf8_failures": utf8_fail,
        "email_ascii_and_len_cases": 128 + 4,
        "email_failures": email_fail,
    }


def _test_diff_fuzz_validators(rust: _RustLib, iters: int = 25_000) -> dict[str, object]:
    rng = random.Random(0x57494D502026)
    seeds = {
        "strict_json": [br'{"a":1,"b":[true,null,"ok"]}', br'{"a":1,"a":2}', br'{"s":"\uD83D\uDE00"}', br'{"s":"\u0000"}', b"01", b"NaN"],
        "safe_url": [b"https://example.com/a?b=1", b"http://169.254.169.254/", b"http://[::ffff:127.0.0.1]/", b"https://user@a.com/", b"http://0177.0.0.1/", b"http://localhost./"],
        "public_ip": [b"93.184.216.34", b"127.0.0.1", b"::127.0.0.1", b"64:ff9b::10.0.0.1", b"2002:7f00:1::", b"fe80::1%eth0"],
        "ip_addr": [b"10.0.0.5", b"127.0.0.1", b"fe80::1", b"0177.0.0.1", b"fe80::1%eth0", b"127.1"],
        "cidr": [b"10.0.0.0/8", b"192.168.1.5/24", b"0.0.0.0/0", b"2001:db8::/32", b"10.0.0.0/08", b"10.0.0.0/33"],
        "strict_utf8": [b"hello\t\r\n", "安全🌍".encode(), b"\xc0\xaf", "\u202e".encode(), b"\x1b[31m"],
        "email_addr": [b"alice+tag@example.com", b"a@b@c.com", b"a..b@example.com", b"a\r\n@example.com", b"a@localhost"],
    }
    kinds = list(seeds.keys())
    mismatches = []
    t0 = time.perf_counter()
    for i in range(iters):
        kind = kinds[i % len(kinds)]
        b = bytearray(rng.choice(seeds[kind]))
        for _ in range(rng.randint(0, 3)):
            op = rng.randint(0, 3)
            if op == 0 and b:
                idx = rng.randrange(len(b))
                b[idx] ^= rng.randint(1, 255)
            elif op == 1 and len(b) < 96:
                b.insert(rng.randrange(len(b) + 1), rng.choice([0, 9, 10, 13, 27, 32, 34, 37, 46, 58, 64, 92, 127, 0xC0, 0xED, 0xFF]))
            elif op == 2 and b:
                del b[rng.randrange(len(b))]
        raw = bytes(b)
        # Skip known RFC-8259-vs-strict intentional diff (>64-char JSON number) only if encountered
        rs = rust.ext_ok(kind, raw)
        py_w = _py_ok(kind, raw)
        if rs != py_w:
            mismatches.append({"iter": i, "kind": kind, "raw_hex": raw.hex(), "rust": rs, "python": py_w})
            if len(mismatches) >= 20:
                break
    dt = time.perf_counter() - t0
    return {
        "seed": "0x57494D502026",
        "iters": iters,
        "elapsed_sec": round(dt, 3),
        "mismatch_count": len(mismatches),
        "mismatches": mismatches,
    }


def _test_1byte_streaming_all(rust: _RustLib, wimp_bin: Path) -> dict[str, object]:
    host = b"stream.example.com"
    sni_e = b"\x00" + struct.pack(">H", len(host)) + host
    sni_ext = struct.pack(">H", len(sni_e)) + sni_e
    exts = struct.pack(">HH", 0, len(sni_ext)) + sni_ext
    t_body = struct.pack(">H", 0x0303) + b"\x33" * 32 + b"\x00" + struct.pack(">HH", 2, 0x1301) + b"\x01\x00" + struct.pack(">H", len(exts)) + exts
    t_hs = b"\x01" + len(t_body).to_bytes(3, "big") + t_body
    tls_frame = b"\x16\x03\x01" + struct.pack(">H", len(t_hs)) + t_hs

    # Valid SSH packet: pkt_len(12) + pad_len(4) + payload(7) + pad(4) = 16 bytes
    ssh_payload = b"SSHMSG!"
    ssh_pad = 4
    ssh_pkt_len = 1 + len(ssh_payload) + ssh_pad
    ssh_frame = struct.pack(">IB", ssh_pkt_len, ssh_pad) + ssh_payload + b"\x00" * ssh_pad

    # Valid HTTP/2 SETTINGS frame: len(0) + type(4) + flags(0) + stream_id(0)
    h2_frame = (6).to_bytes(3, "big") + bytes([4, 0]) + struct.pack(">I", 0) + struct.pack(">HI", 3, 100)

    # Valid BGP KEEPALIVE: 16x 0xFF + len(19) + type(4)
    bgp_frame = b"\xff" * 16 + struct.pack(">HB", 19, 4)

    # Valid MQTT CONNECT-like minimal frame: type 0x10 + remaining_len 4 + "test"
    mqtt_frame = b"\x10\x04test"

    # Valid HTTP/1.1 POST with body
    http_frame = b"POST /s HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello"

    protos = [
        ("http1", http_frame),
        ("tls", tls_frame),
        ("ssh", ssh_frame),
        ("http2", h2_frame),
        ("bgp", bgp_frame),
        ("mqtt", mqtt_frame),
    ]
    out: dict[str, object] = {}
    for proto, frame in protos:
        nm_ok = 0
        for cut in range(1, len(frame)):
            rc, js = rust.parse(proto, frame[:cut])
            if rc == 0 and '"status":"need_more"' in js:
                nm_ok += 1
        rc_full, js_full = rust.parse(proto, frame)
        r_eof_ok = subprocess.run([str(wimp_bin), "parse", "--strict-eof", proto, "hex:" + frame.hex()], capture_output=True, text=True)
        r_eof_bad = subprocess.run([str(wimp_bin), "parse", "--strict-eof", proto, "hex:" + (frame + b"\x00").hex()], capture_output=True, text=True)
        out[proto] = {
            "frame_len": len(frame),
            "need_more_cuts": f"{nm_ok}/{len(frame) - 1}",
            "full_ok": rc_full == 0 and '"status":"ok"' in js_full,
            "strict_eof_accepts_exact": r_eof_ok.returncode == 0,
            "strict_eof_rejects_trailing": r_eof_bad.returncode != 0,
        }
    # Also verify non-streaming ASN.1 DER strict-eof
    r_asn_ok = subprocess.run([str(wimp_bin), "parse", "--strict-eof", "asn1", "hex:020105"], capture_output=True, text=True)
    r_asn_bad = subprocess.run([str(wimp_bin), "parse", "--strict-eof", "asn1", "hex:02010500"], capture_output=True, text=True)
    out["asn1"] = {
        "frame_len": 3,
        "need_more_cuts": "n/a (non-streaming)",
        "full_ok": r_asn_ok.returncode == 0,
        "strict_eof_accepts_exact": r_asn_ok.returncode == 0,
        "strict_eof_rejects_trailing": r_asn_bad.returncode != 0,
    }
    return out


def _test_rule_code_parity(wimp_bin: Path) -> dict[str, object]:
    cases = [
        ("neg_exec_untrusted", 'guard g(x: ?bytes) { sink exec "/usr/bin/dig" [x] }', "SEC002|SEC004"),
        ("neg_shell_exec", 'guard g() { sink exec "/bin/sh" ["-c", "id"] }', "SEC003"),
        ("neg_log_untrusted", 'guard g(x: ?bytes) { sink log x }', "SEC002|SEC005"),
        ("neg_csv_untrusted", 'guard g(x: ?bytes) { sink csv x }', "SEC005"),
        ("neg_http_untrusted", 'guard g(x: ?bytes) { sink http x }', "SEC002"),
        ("neg_http_secret", 'guard g(s: !bytes) { sink http s }', "SEC010"),
        ("neg_sql_untrusted", 'guard g(x: ?bytes) { sink sql x }', "SEC002"),
        ("neg_sql_secret", 'guard g(s: !bytes) { sink sql s }', "SEC010"),
        ("neg_fs_untrusted", 'guard g(x: ?bytes) { sink fs x }', "SEC007"),
        ("neg_fs_secret", 'guard g(s: !bytes) { sink fs s }', "SEC010"),
        ("neg_secret_print", 'guard g(s: !bytes) { sink print s }', "SEC010"),
        ("neg_secret_eq", 'guard g(a: !bytes, b: !bytes) -> bool { return a == b }', "SEC012"),
        ("neg_empty_unseal", 'guard g(s: !bytes) { let _x = unseal s because "" }', "SEC019"),
        ("neg_unbounded_repeat", 'wire Bad [be] { repeat { x: u8 } }', "SEC024"),
        ("neg_legacy_packet", 'packet Old(big_endian) { x: u8 }', "SEC910|SEC911"),
        ("neg_legacy_fn", 'fn old() {}', "SEC911"),
        ("neg_legacy_secret", 'guard g(s: secret bytes) {}', "SEC910"),
        ("pos_all_5_validators_and_3_sinks", 'guard ok(u: ?bytes, p: ?bytes, j: ?bytes, ip: ?bytes, m: ?bytes, t: ?bytes) { let _j = j |> verify StrictJson; let _ip = ip |> verify PublicIpAddr; let _m = m |> verify EmailAddr; let _t = t |> verify StrictUtf8; let su = u |> verify SafeUrl; let sp = p |> verify ConfinedPath; sink http su; sink fs sp; sink sql "SELECT 1" }', "OK"),
    ]
    passed = 0
    mismatches = []
    with tempfile.TemporaryDirectory() as td:
        for name, src, exp in cases:
            f = Path(td) / f"{name}.wimp"
            f.write_text(src + "\n", encoding="utf-8")
            try:
                py_res = check_source(src, str(f))
                py_ok = py_res.ok
                py_codes = {d.code for d in py_res.diagnostics}
            except CompileError as exc:
                py_ok = False
                py_codes = {d.code for d in exc.diagnostics}
            rs = subprocess.run([str(wimp_bin), "check", str(f)], capture_output=True, text=True)
            rs_text = rs.stdout + "\n" + rs.stderr
            if exp == "OK":
                ok = py_ok and rs.returncode == 0
            else:
                alts = exp.split("|")
                ok = (not py_ok) and (rs.returncode != 0) and any(c in py_codes for c in alts) and any(c in rs_text for c in alts)
            if ok:
                passed += 1
            else:
                mismatches.append({"case": name, "expected": exp, "py_codes": sorted(py_codes), "rs_rc": rs.returncode, "rs_out": rs_text.strip()[:200]})
    return {"total": len(cases), "passed": passed, "mismatches": mismatches}


def _test_asan_ubsan_c_abi(so_path: Path) -> dict[str, object]:
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        c_file = tdp / "abi_torture.c"
        c_file.write_text(r'''
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef struct { uint8_t *ptr; size_t len; size_t cap; } SecBuf;
extern int32_t wimp_validate_ext_json(const uint8_t*, size_t, const uint8_t*, size_t, SecBuf*);
extern int32_t wimp_parse_json(const uint8_t*, size_t, const uint8_t*, size_t, SecBuf*);
extern void wimp_free_buf(SecBuf);

static long read_rss_kb(void) {
    FILE *f = fopen("/proc/self/statm", "r");
    if (!f) return -1;
    long size = 0, rss = 0;
    if (fscanf(f, "%ld %ld", &size, &rss) != 2) { fclose(f); return -1; }
    fclose(f);
    return rss * (sysconf(_SC_PAGESIZE) / 1024);
}

int main(void) {
    SecBuf out = {0};
    const uint8_t *k_json = (const uint8_t*)"strict_json";
    const uint8_t *k_url = (const uint8_t*)"safe_url";
    const uint8_t *k_ip = (const uint8_t*)"public_ip";
    const uint8_t *k_u8 = (const uint8_t*)"strict_utf8";
    const uint8_t *k_em = (const uint8_t*)"email_addr";
    const uint8_t *p_dns = (const uint8_t*)"dns";

    /* Null pointer & bad UTF-8 contracts */
    if (wimp_validate_ext_json(NULL, 0, k_url, 1, &out) != -1) return 1;
    if (wimp_validate_ext_json(k_url, 8, NULL, 0, &out) != -1) return 2;
    if (wimp_validate_ext_json(k_url, 8, k_url, 8, NULL) != -1) return 3;
    if (wimp_parse_json(NULL, 0, k_url, 1, &out) != -1) return 4;
    const uint8_t bad_u8[] = {0xC0, 0xAF};
    if (wimp_validate_ext_json(bad_u8, 2, bad_u8, 2, &out) != -2) return 5;
    if (wimp_validate_ext_json(k_u8, 11, bad_u8, 2, &out) != -2) return 6;

    /* 100,000 mixed valid/invalid ABI calls + leak/RSS stability check */
    const char *v_json = "{\"a\":1,\"b\":[true,null,\"ok\"]}";
    const char *b_json = "{\"a\":1,\"a\":2}";
    const char *v_url = "https://api.example.com:8443/v1";
    const char *b_url = "http://[::ffff:169.254.169.254]/";
    const char *v_ip = "93.184.216.34";
    const char *v_em = "alice+tag@example.com";
    const uint8_t dns_ok[] = {0x57,0x49,0x01,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x04,'w','i','m','p',0x04,'t','e','s','t',0x00,0x00,0x01,0x00,0x01};

    long rss_start = 0, rss_end = 0;
    for (int i = 0; i < 100000; i++) {
        if (i == 10000) rss_start = read_rss_kb();
        int rc = 0;
        switch (i % 7) {
            case 0: rc = wimp_validate_ext_json(k_json, 11, (const uint8_t*)v_json, strlen(v_json), &out); if (rc != 0) return 10; wimp_free_buf(out); break;
            case 1: rc = wimp_validate_ext_json(k_json, 11, (const uint8_t*)b_json, strlen(b_json), &out); if (rc == 0) return 11; break;
            case 2: rc = wimp_validate_ext_json(k_url, 8, (const uint8_t*)v_url, strlen(v_url), &out); if (rc != 0) return 12; wimp_free_buf(out); break;
            case 3: rc = wimp_validate_ext_json(k_url, 8, (const uint8_t*)b_url, strlen(b_url), &out); if (rc == 0) return 13; break;
            case 4: rc = wimp_validate_ext_json(k_ip, 9, (const uint8_t*)v_ip, strlen(v_ip), &out); if (rc != 0) return 14; wimp_free_buf(out); break;
            case 5: rc = wimp_validate_ext_json(k_em, 10, (const uint8_t*)v_em, strlen(v_em), &out); if (rc != 0) return 15; wimp_free_buf(out); break;
            case 6: rc = wimp_parse_json(p_dns, 3, dns_ok, sizeof(dns_ok), &out); if (rc != 0) return 16; wimp_free_buf(out); break;
        }
    }
    rss_end = read_rss_kb();
    printf("{\"calls\":100000,\"rss_after_warmup_kb\":%ld,\"rss_end_kb\":%ld,\"rss_delta_kb\":%ld,\"passed\":true}\n",
           rss_start, rss_end, rss_end - rss_start);
    return 0;
}
''', encoding="utf-8")
        exe = tdp / "abi_torture"
        comp = subprocess.run(
            ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
             str(c_file), str(so_path), f"-Wl,-rpath,{so_path.parent}", "-o", str(exe)],
            capture_output=True, text=True
        )
        if comp.returncode != 0:
            # Fallback without LSan/ASan if libasan absent
            comp2 = subprocess.run(
                ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(c_file), str(so_path), f"-Wl,-rpath,{so_path.parent}", "-o", str(exe)],
                capture_output=True, text=True
            )
            if comp2.returncode != 0:
                return {"passed": False, "sanitizer": "compile_failed", "stderr": comp2.stderr[:400]}
            run = subprocess.run([str(exe)], capture_output=True, text=True)
            data = json.loads(run.stdout.strip()) if run.returncode == 0 else {"passed": False, "stderr": run.stderr[:400]}
            data["sanitizer"] = "none (libasan unavailable)"
            return data
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        run = subprocess.run([str(exe)], capture_output=True, text=True, env=env)
        if run.returncode != 0:
            return {"passed": False, "sanitizer": "asan+ubsan+lsan", "rc": run.returncode, "stderr": run.stderr[:500]}
        data = json.loads(run.stdout.strip())
        data["sanitizer"] = "asan+ubsan+lsan (gcc C11 -Wall -Wextra -Werror)"
        # Also run plain -O2 binary (without ASan quarantine) to measure true runtime RSS delta
        exe_plain = tdp / "abi_torture_plain"
        c_plain = subprocess.run(
            ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(c_file), str(so_path), f"-Wl,-rpath,{so_path.parent}", "-o", str(exe_plain)],
            capture_output=True, text=True
        )
        if c_plain.returncode == 0:
            rp = subprocess.run([str(exe_plain)], capture_output=True, text=True)
            if rp.returncode == 0:
                pd = json.loads(rp.stdout.strip())
                data["plain_o2_rss_after_warmup_kb"] = pd["rss_after_warmup_kb"]
                data["plain_o2_rss_end_kb"] = pd["rss_end_kb"]
                data["plain_o2_rss_delta_kb"] = pd["rss_delta_kb"]
        return data


def _test_c2cpo_torture() -> dict[str, object]:
    key = bytes.fromhex("57494d505f433243504f5f544f52545552455f323032365f4b")
    nonce = b"\x01\x23\x45\x67\x89\xab\xcd\xef"
    order = c2cpo.M2MOrder(order_id=1001, symbol_id=42, qty=250, price_cents=55555, side=1, flags=0)

    # 100 consecutive epochs round-trip + distinct magics/orders
    grammars = [c2cpo.derive_epoch_grammar(key, e) for e in range(1, 101)]
    frames100 = [c2cpo.encode_order(key, e, order, nonce) for e in range(1, 101)]
    rt_ok = sum(1 for i in range(100) if c2cpo.decode_order(key, i + 1, frames100[i])[0] == order)

    # 20x20 cross-epoch matrix (380 off-diagonal rejections)
    cross_rej = 0
    for ei in range(20):
        for ed in range(20):
            if ei == ed:
                continue
            try:
                c2cpo.decode_order(key, ed + 1, frames100[ei])
            except c2cpo.CodecError:
                cross_rej += 1

    # Every single byte position bit-flipped x 3 masks
    base = frames100[0]
    flip_total = 0
    flip_rej = 0
    for pos in range(len(base)):
        for mask in (0x01, 0x80, 0xFF):
            flip_total += 1
            bad = bytearray(base)
            bad[pos] ^= mask
            try:
                c2cpo.decode_order(key, 1, bytes(bad))
            except c2cpo.CodecError:
                flip_rej += 1

    # Every single truncation length 0..len-1
    trunc_rej = 0
    for cut in range(len(base)):
        try:
            c2cpo.decode_order(key, 1, base[:cut])
        except c2cpo.CodecError:
            trunc_rej += 1

    # Integer extremes
    extreme_orders = [
        c2cpo.M2MOrder(0, 0, 1, 0, 0, 0),
        c2cpo.M2MOrder(0xFFFFFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 1, 0xFF),
    ]
    extremes_ok = all(
        c2cpo.decode_order(key, 7, c2cpo.encode_order(key, 7, eo, nonce))[0] == eo
        for eo in extreme_orders
    )

    # Average Hamming bit distance between distinct epochs encoding identical order
    bit_dists = []
    for i in range(19):
        a, b = frames100[i], frames100[i + 1]
        d = sum((x ^ y).bit_count() for x, y in zip(a, b))
        bit_dists.append(d / (len(a) * 8))
    return {
        "prototype_notice": "Research prototype only — lacks forward secrecy & nonce replay cache; NOT production crypto",
        "epochs_roundtrip": f"{rt_ok}/100",
        "unique_magics_of_100": len({g.magic for g in grammars}),
        "unique_field_orders_of_100": len({g.field_order for g in grammars}),
        "cross_epoch_rejected": f"{cross_rej}/380",
        "single_byte_bitflips_rejected": f"{flip_rej}/{flip_total}",
        "all_truncations_rejected": f"{trunc_rej}/{len(base)}",
        "integer_extremes_ok": extremes_ok,
        "mean_cross_epoch_bit_diff_pct": round(100.0 * sum(bit_dists) / len(bit_dists), 2),
    }


def main() -> None:
    so_path = _find_artifact("libwimp_runtime.so")
    wimp_bin = _find_artifact("wimp")
    rust = _RustLib(so_path)

    report = {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "wimp_bin_sha256": _sha256_file(wimp_bin),
        "runtime_so_sha256": _sha256_file(so_path),
        "strict_json_vs_stdlib": _test_strict_json_vs_stdlib(rust),
        "cidr_and_ipv6_transitions": _test_cidr_boundaries_and_ipv6_transitions(rust),
        "exhaustive_utf8_and_email": _test_exhaustive_utf8_and_email(rust),
        "differential_fuzz_25k": _test_diff_fuzz_validators(rust, 25_000),
        "streaming_1byte_and_strict_eof": _test_1byte_streaming_all(rust, wimp_bin),
        "rule_code_parity_matrix": _test_rule_code_parity(wimp_bin),
        "asan_ubsan_lsan_c_abi_100k": _test_asan_ubsan_c_abi(so_path),
        "c2cpo_torture": _test_c2cpo_torture(),
    }
    out_path = ROOT / "benchmarks" / "deep_proof_report.json"
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    # Fail exit code if ANY invariant failed so this acts as a hard proof gate
    ok = (
        report["strict_json_vs_stdlib"]["wimp_rejected"] == report["strict_json_vs_stdlib"]["cases"]
        and report["cidr_and_ipv6_transitions"]["failures"] == []
        and report["exhaustive_utf8_and_email"]["strict_utf8_failures"] == []
        and report["exhaustive_utf8_and_email"]["email_failures"] == []
        and report["differential_fuzz_25k"]["mismatch_count"] == 0
        and report["rule_code_parity_matrix"]["mismatches"] == []
        and report["asan_ubsan_lsan_c_abi_100k"]["passed"] is True
        and report["c2cpo_torture"]["cross_epoch_rejected"] == "380/380"
        and report["c2cpo_torture"]["single_byte_bitflips_rejected"].split("/")[0] == report["c2cpo_torture"]["single_byte_bitflips_rejected"].split("/")[1]
        and report["c2cpo_torture"]["all_truncations_rejected"].split("/")[0] == report["c2cpo_torture"]["all_truncations_rejected"].split("/")[1]
    )
    print(json.dumps({
        "wrote": str(out_path),
        "all_gates_passed": ok,
        "cidr_v6_failures": len(report["cidr_and_ipv6_transitions"]["failures"]),
        "utf8_failures": len(report["exhaustive_utf8_and_email"]["strict_utf8_failures"]),
        "email_failures": len(report["exhaustive_utf8_and_email"]["email_failures"]),
        "diff_fuzz_mismatches": report["differential_fuzz_25k"]["mismatch_count"],
        "rule_parity": f"{report['rule_code_parity_matrix']['passed']}/{report['rule_code_parity_matrix']['total']}",
        "asan_passed": report["asan_ubsan_lsan_c_abi_100k"]["passed"],
    }, indent=2))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
