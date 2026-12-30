# SPDX-License-Identifier: MIT OR Apache-2.0
"""Deep edge-case tests for v0.3 extended validators, sinks, demos, C2CPO codec,
and Rust<->Python differential parity (when wimp / libwimp_runtime.so are built)."""
from __future__ import annotations

import ctypes
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from wimp.typecheck import check_source
from wimp.diagnostics import CompileError
from wimp.runtime import SecError
from wimp.validators_ext import (
    cidr_contains,
    parse_cidr,
    parse_email_addr,
    parse_ip_addr,
    parse_public_ip,
    parse_safe_url,
    parse_strict_json,
    parse_strict_utf8,
)

# Load demos/c2cpo_m2m_demo.py dynamically
_C2CPO_PATH = ROOT / "demos" / "c2cpo_m2m_demo.py"
_spec = importlib.util.spec_from_file_location("c2cpo_m2m_demo", _C2CPO_PATH)
assert _spec and _spec.loader
c2cpo = importlib.util.module_from_spec(_spec)
sys.modules["c2cpo_m2m_demo"] = c2cpo
_spec.loader.exec_module(c2cpo)


def _find_wimp_bin() -> str | None:
    env_bin = os.environ.get("WIMP_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for cand in [
        Path.home() / ".cache" / "wimp-target" / "release" / "wimp",
        ROOT / "wimp-rs" / "target" / "release" / "wimp",
    ]:
        if cand.is_file():
            return str(cand)
    return shutil.which("wimp")


def _find_runtime_so() -> str | None:
    env_so = os.environ.get("WIMP_SO")
    if env_so and Path(env_so).is_file():
        return env_so
    for cand in [
        Path.home() / ".cache" / "wimp-target" / "release" / "libwimp_runtime.so",
        ROOT / "wimp-rs" / "target" / "release" / "libwimp_runtime.so",
    ]:
        if cand.is_file():
            return str(cand)
    return None


class _SecBuf(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.c_void_p),
        ("len", ctypes.c_size_t),
        ("cap", ctypes.c_size_t),
    ]


class TestStrictJsonEdgeCases(unittest.TestCase):
    VALID = [
        b"{}",
        b"[]",
        b"null",
        b"true",
        b"false",
        b"0",
        b"-0",
        b"42",
        b"-3.14e+2",
        br'{"a":1,"b":[true,null,"ok\u0041"]}',
        br'{"emoji":"\uD83D\uDE00"}',
        br'{"escaped_backslash":"\\u0000"}',
        '{"utf8":"héllo 🌍"}'.encode("utf-8"),
        b"[" * 30 + b"]" * 30,
        b'{"a":{"b":{"c":1}}}',
        b"  \t\r\n {\"k\": 1} \n ",
    ]
    INVALID = [
        b"",
        b"   ",
        b"\xef\xbb\xbf{}",
        br'{"a":1,"a":2}',
        br'{"a":1,"\u0061":2}',
        br'{"x":{"a":1,"a":2}}',
        br'{"s":"\uD800"}',
        br'{"s":"\uDC00"}',
        br'{"s":"\uD800\u0041"}',
        br'{"s":"\uD800\uD800"}',
        br'{"s":"\u0000"}',
        b'{"s":"a\tb"}',
        b'{"s":"a\nb"}',
        b'{"s":"a\x00b"}',
        b"01",
        b"-01",
        b"+1",
        b".5",
        b"1.",
        b"1e",
        b"NaN",
        b"Infinity",
        b"-Infinity",
        b"{} trailing",
        b"1 2",
        b"{'a':1}",
        b'{"a":1,}',
        b"[1,2,]",
        b"\xff\xfe",
        b"[" * 35 + b"]" * 35,
        b"[" + b",".join([b"1"] * 4200) + b"]",
        b'{"a":' + b"1" + b"}",  # overwritten? nope, sanity below
    ]

    def test_valid_strict_json(self) -> None:
        for payload in self.VALID:
            parse_strict_json(payload)

    def test_invalid_strict_json(self) -> None:
        bad_list = [x for x in self.INVALID if x != b'{"a":1}']
        bad_list.append(b'{"a":1')
        bad_list.append(br'{"a":"\x41"}')
        bad_list.append(br'{"a":"\uZZZZ"}')
        bad_list.append(b'"unterminated')
        for payload in bad_list:
            with self.assertRaises(SecError, msg=f"expected rejection for {payload!r}"):
                parse_strict_json(payload)


class TestSafeUrlAndPublicIpEdgeCases(unittest.TestCase):
    VALID_URLS = [
        "https://example.com/",
        "https://example.com/api/v1?x=1&y=2",
        "http://sub.example.org:8080/health",
        "http://93.184.216.34/",
        "https://1.1.1.1:443/dns-query",
        "https://[2606:2800:220:1:248:1893:25c8:1946]/",
        "https://[2606:4700:4700::1111]:8443/ok",
    ]
    INVALID_URLS = [
        "",
        "example.com/no-scheme",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "dict://127.0.0.1:11211/stat",
        "data:text/html,hi",
        "https://user@example.com/",
        "https://user:pass@example.com/",
        "https://example.com\\@127.0.0.1/",
        "https://example.com/#frag",
        "https://example.com/\r\nX-Inject: 1",
        "https://example.com/a b",
        "https://example.com/\x00",
        "http://localhost/",
        "http://localhost./",
        "http://sub.localhost/",
        "http://printer.local/",
        "http://metadata.internal/",
        "http://127.0.0.1/",
        "http://127.0.0.1./",
        "http://127.255.255.254/",
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://172.31.255.254/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/",
        "http://0.0.0.0/",
        "http://224.0.0.1/",
        "http://255.255.255.255/",
        "http://192.0.2.1/",
        "http://198.18.0.1/",
        "http://198.51.100.1/",
        "http://203.0.113.1/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "http://127.0.1/",
        "http://[::1]/",
        "http://[::]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://[::ffff:10.0.0.1]/",
        "http://[fe80::1]/",
        "http://[fc00::1]/",
        "http://[fd12:3456::1]/",
        "http://[2001:db8::1]/",
        "http://[ff02::1]/",
        "http://[fe80::1%25eth0]/",
        "https://example.com:0/",
        "https://example.com:65536/",
        "https://example.com:/",
        "https://example.com:abc/",
        "https://-bad.example.com/",
        "https://" + ("a" * 2050) + ".com/",
    ]
    VALID_IPS = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946", "2606:4700:4700::1111"]
    INVALID_IPS = [
        "",
        "127.0.0.1",
        "10.1.2.3",
        "172.16.5.4",
        "192.168.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "192.0.2.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1",
        "127.1",
        "::1",
        "::",
        "::ffff:127.0.0.1",
        "fe80::1",
        "fe80::1%eth0",
        "fc00::1",
        "2001:db8::1",
        "ff02::1",
        "not-an-ip",
    ]

    def test_valid_urls(self) -> None:
        for url in self.VALID_URLS:
            parse_safe_url(url)

    def test_invalid_urls(self) -> None:
        for url in self.INVALID_URLS:
            with self.assertRaises(SecError, msg=f"expected SafeUrl rejection for {url!r}"):
                parse_safe_url(url)

    def test_valid_public_ips(self) -> None:
        for ip in self.VALID_IPS:
            parse_public_ip(ip)

    def test_invalid_public_ips(self) -> None:
        for ip in self.INVALID_IPS:
            with self.assertRaises(SecError, msg=f"expected PublicIpAddr rejection for {ip!r}"):
                parse_public_ip(ip)


class TestStrictUtf8AndEmailEdgeCases(unittest.TestCase):
    def test_strict_utf8(self) -> None:
        for ok in [b"", b"hello\tworld\r\n", "安全 🌍".encode("utf-8")]:
            parse_strict_utf8(ok)
        for bad in [
            b"\xc0\xaf",
            b"\xe0\x80",
            b"\xff",
            b"a\x00b",
            b"a\x1b[31mb",
            b"a\x07b",
            b"a\x08b",
            b"a\x7fb",
            "\ufeffhi".encode("utf-8"),
            "a\u202eb".encode("utf-8"),
            "a\u202ab".encode("utf-8"),
            "a\u2066b".encode("utf-8"),
            "a\u200eb".encode("utf-8"),
            "a\u200fb".encode("utf-8"),
            "a\u061cb".encode("utf-8"),
        ]:
            with self.assertRaises(SecError, msg=f"expected StrictUtf8 rejection for {bad!r}"):
                parse_strict_utf8(bad)

    def test_email_addr(self) -> None:
        for ok in ["alice@example.com", "alice.bob+tag@sub.example.org", "u_1-2@my-org.io"]:
            parse_email_addr(ok)
        for bad in [
            "",
            "no-at.example.com",
            "a@b@c.com",
            "alice\r\nBcc:evil@x.com@example.com",
            '"quoted"@example.com',
            ".lead@example.com",
            "trail.@example.com",
            "a..b@example.com",
            "a@localhost",
            "a;id@example.com",
            "a|sh@example.com",
            "a$x@example.com",
            "a b@example.com",
            "é@example.com",
            "a" * 65 + "@example.com",
            "a@" + "b" * 250 + ".com",
            "-flag@example.com",
        ]:
            with self.assertRaises(SecError, msg=f"expected EmailAddr rejection for {bad!r}"):
                parse_email_addr(bad)


class TestIpAddrAndCidrEdgeCases(unittest.TestCase):
    VALID_IPS = ["10.0.0.5", "127.0.0.1", "192.168.1.10", "93.184.216.34", "::1", "fe80::1", "2001:db8::1", "2606:2800:220:1:248:1893:25c8:1946"]
    INVALID_IPS = ["", "0177.0.0.1", "127.1", "2130706433", "0x7f000001", "fe80::1%eth0", " 10.0.0.1", "10.0.0.1\n", "999.0.0.1", "not-an-ip"]
    VALID_CIDRS = ["0.0.0.0/0", "10.0.0.0/8", "192.168.1.0/24", "192.0.2.1/32", "::/0", "2001:db8::/32", "fe80::/10", "2606:4700:4700::1111/128"]
    INVALID_CIDRS = [
        "", "10.0.0.1/8", "192.168.1.5/24", "10.0.0.0/33", "10.0.0.0/08", "10.0.0.0/-1",
        "10.0.0.0/+8", "10.0.0.0/", "10.0.0.0", "10.0.0.0/8/16", "010.0.0.0/8",
        "2001:db8::1/32", "2001:db8::/129", "2001:db8::/032", "fe80::%eth0/10",
    ]

    def test_ip_addr_and_cidr(self) -> None:
        for ip in self.VALID_IPS:
            parse_ip_addr(ip)
        for bad in self.INVALID_IPS:
            with self.assertRaises(SecError, msg=f"expected IpAddr rejection for {bad!r}"):
                parse_ip_addr(bad)
        for c in self.VALID_CIDRS:
            parse_cidr(c)
        for bad in self.INVALID_CIDRS:
            with self.assertRaises(SecError, msg=f"expected Cidr rejection for {bad!r}"):
                parse_cidr(bad)
        self.assertTrue(cidr_contains("10.0.0.0/8", "10.255.0.1"))
        self.assertFalse(cidr_contains("10.0.0.0/8", "11.0.0.1"))
        self.assertTrue(cidr_contains("0.0.0.0/0", "93.184.216.34"))
        self.assertTrue(cidr_contains("2001:db8::/32", "2001:db8::42"))
        self.assertFalse(cidr_contains("2001:db8::/32", "2001:db9::1"))
        self.assertFalse(cidr_contains("2001:db8::/32", "10.0.0.1"))


class TestExtendedSinksAndDemos(unittest.TestCase):
    def test_sink_http_sql_fs_policy(self) -> None:
        neg_cases = [
            ('guard g(u: ?bytes) { sink http u }', "SEC002"),
            ('guard g(s: !bytes) { sink http s }', "SEC010"),
            ('guard g(q: ?bytes) { sink sql q }', "SEC002"),
            ('guard g(s: !bytes) { sink sql s }', "SEC010"),
            ('guard g(p: ?bytes) { sink fs p }', "SEC007"),
            ('guard g(s: !bytes) { sink fs s }', "SEC010"),
        ]
        for src, code in neg_cases:
            try:
                res = check_source(src, "neg.wimp")
                codes = {d.code for d in res.diagnostics}
            except CompileError as exc:
                codes = {d.code for d in exc.diagnostics}
            self.assertIn(code, codes, f"expected {code} in {codes} for {src}")

        pos = """
guard ok_all(u: ?bytes, p: ?bytes, j: ?bytes, ip: ?bytes, m: ?bytes, txt: ?bytes) {
    let _j = j |> verify StrictJson
    let _ip = ip |> verify PublicIpAddr
    let _m = m |> verify EmailAddr
    let _t = txt |> verify StrictUtf8
    let su = u |> verify SafeUrl
    let sp = p |> verify ConfinedPath
    sink http su
    sink fs sp
    sink sql "SELECT 1 WHERE id = $1"
}
"""
        res = check_source(pos, "pos.wimp")
        self.assertTrue(res.ok, f"unexpected errors: {res.diagnostics}")

    def test_all_deep_demos_check_pass(self) -> None:
        demos = sorted(
            list((ROOT / "demos").glob("*.wimp")) + list((ROOT / "demos").glob("*.wsec"))
        )
        self.assertGreaterEqual(len(demos), 5)
        for p in demos:
            res = check_source(p.read_text(encoding="utf-8"), str(p))
            self.assertTrue(res.ok, f"{p.name} failed Python check: {res.diagnostics}")


class TestC2CPOM2MPrototype(unittest.TestCase):
    def setUp(self) -> None:
        self.key = bytes.fromhex("57494d505f433243504f5f544553545f4b45595f32303236")
        self.nonce = b"\x11\x22\x33\x44\x55\x66\x77\x88"
        self.order = c2cpo.M2MOrder(order_id=9001, symbol_id=12, qty=50, price_cents=9950, side=1, flags=2)

    def test_epochs_roundtrip_and_distinct_grammars(self) -> None:
        grammars = [c2cpo.derive_epoch_grammar(self.key, e) for e in range(1, 6)]
        self.assertGreaterEqual(len({g.field_order for g in grammars}), 3)
        self.assertGreaterEqual(len({g.magic for g in grammars}), 5)
        for e in range(1, 6):
            frame = c2cpo.encode_order(self.key, e, self.order, self.nonce)
            dec, got_nonce = c2cpo.decode_order(self.key, e, frame)
            self.assertEqual(dec, self.order)
            self.assertEqual(got_nonce, self.nonce)

    def test_cross_epoch_replay_all_pairs_rejected(self) -> None:
        frames = {e: c2cpo.encode_order(self.key, e, self.order, self.nonce) for e in range(1, 5)}
        for e_enc in range(1, 5):
            for e_dec in range(1, 5):
                if e_enc == e_dec:
                    continue
                with self.assertRaises(c2cpo.CodecError):
                    c2cpo.decode_order(self.key, e_dec, frames[e_enc])

    def test_json_tamper_trunc_trailing_and_invalid_inputs_rejected(self) -> None:
        f = c2cpo.encode_order(self.key, 1, self.order, self.nonce)
        with self.assertRaises(c2cpo.CodecError):
            c2cpo.decode_order(self.key, 1, json.dumps(self.order.__dict__).encode())
        with self.assertRaises(c2cpo.CodecError):
            c2cpo.decode_order(self.key, 1, f + b"\x00")
        with self.assertRaises(c2cpo.CodecError):
            c2cpo.decode_order(self.key, 1, f[:-1])
        for idx in (0, 5, c2cpo.HEADER_LEN, len(f) - 1):
            bad = bytearray(f)
            bad[idx] ^= 0x80
            with self.assertRaises(c2cpo.CodecError):
                c2cpo.decode_order(self.key, 1, bytes(bad))
        with self.assertRaises(c2cpo.CodecError):
            c2cpo.derive_epoch_grammar(b"short", 1)
        with self.assertRaises(c2cpo.CodecError):
            c2cpo.encode_order(self.key, 1, self.order, b"bad")
        with self.assertRaises(c2cpo.CodecError):
            c2cpo.encode_order(self.key, 1, c2cpo.M2MOrder(1, 1, 0, 10, 0), self.nonce)


class TestRustDifferentialParity(unittest.TestCase):
    def test_rust_so_validator_parity(self) -> None:
        so = _find_runtime_so()
        if not so:
            self.skipTest("libwimp_runtime.so not built")
        lib = ctypes.CDLL(so)
        lib.wimp_validate_ext_json.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(_SecBuf)
        ]
        lib.wimp_validate_ext_json.restype = ctypes.c_int
        lib.wimp_free_buf.argtypes = [_SecBuf]
        lib.wimp_free_buf.restype = None

        def rust_ok(kind: str, data: bytes) -> bool:
            kb = kind.encode("ascii")
            out = _SecBuf()
            rc = lib.wimp_validate_ext_json(kb, len(kb), data, len(data), ctypes.byref(out))
            if rc == 0:
                lib.wimp_free_buf(out)
                return True
            return False

        cases: list[tuple[str, bytes, callable]] = []
        for p in TestStrictJsonEdgeCases.VALID:
            cases.append(("strict_json", p, parse_strict_json))
        for p in TestStrictJsonEdgeCases.INVALID:
            if p != b'{"a":1}':
                cases.append(("strict_json", p, parse_strict_json))
        for u in TestSafeUrlAndPublicIpEdgeCases.VALID_URLS + TestSafeUrlAndPublicIpEdgeCases.INVALID_URLS:
            cases.append(("safe_url", u.encode("utf-8", errors="strict"), lambda b: parse_safe_url(b.decode("utf-8"))))
        for ip in TestSafeUrlAndPublicIpEdgeCases.VALID_IPS + TestSafeUrlAndPublicIpEdgeCases.INVALID_IPS:
            cases.append(("public_ip", ip.encode("utf-8"), lambda b: parse_public_ip(b.decode("utf-8"))))
        for ip in TestIpAddrAndCidrEdgeCases.VALID_IPS + TestIpAddrAndCidrEdgeCases.INVALID_IPS:
            cases.append(("ip_addr", ip.encode("utf-8"), lambda b: parse_ip_addr(b.decode("utf-8"))))
        for c in TestIpAddrAndCidrEdgeCases.VALID_CIDRS + TestIpAddrAndCidrEdgeCases.INVALID_CIDRS:
            cases.append(("cidr", c.encode("utf-8"), lambda b: parse_cidr(b.decode("utf-8"))))

        mismatches = []
        for kind, raw, py_fn in cases:
            try:
                py_fn(raw)
                py_res = True
            except SecError:
                py_res = False
            rs_res = rust_ok(kind, raw)
            if py_res != rs_res:
                mismatches.append((kind, raw[:60], py_res, rs_res))
        self.assertEqual(mismatches, [], f"Rust/Python validator parity mismatches: {mismatches}")

    def test_rust_cli_demos_and_strict_eof(self) -> None:
        wimp_bin = _find_wimp_bin()
        if not wimp_bin:
            self.skipTest("wimp binary not built")
        demos = sorted(
            list((ROOT / "demos").glob("*.wimp")) + list((ROOT / "demos").glob("*.wsec"))
        )
        for p in demos:
            r = subprocess.run([wimp_bin, "check", str(p)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"Rust wimp check failed for {p.name}: {r.stderr}")
        # Strict EOF must reject trailing byte on ASN.1 DER INTEGER 5 (02 01 05) + 00
        r_ok = subprocess.run([wimp_bin, "parse", "--strict-eof", "asn1", "hex:020105"], capture_output=True, text=True)
        self.assertEqual(r_ok.returncode, 0, r_ok.stdout)
        r_bad = subprocess.run([wimp_bin, "parse", "--strict-eof", "asn1", "hex:02010500"], capture_output=True, text=True)
        self.assertNotEqual(r_bad.returncode, 0, f"expected --strict-eof rejection: {r_bad.stdout}")


if __name__ == "__main__":
    unittest.main()
