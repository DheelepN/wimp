"""Comprehensive test suite for wimp v0.1 (compiler, taint, secrets, parsers, fuzz, codegen)."""

from __future__ import annotations

import json
import random
import struct
import tempfile
import time
import unittest
from pathlib import Path

from wimp.cli import main as cli_main
from wimp.codegen import emit_c_header, emit_python_wrapper, emit_rust, write_artifacts
from wimp.diagnostics import CompileError
from wimp.interpreter import run_main
from wimp.parser import parse
from wimp.runtime import (
    ConfinedPath,
    CsvSafeCell,
    DnsHeader,
    DnsMessage,
    DnsQuestion,
    DnsRecord,
    Hostname,
    Http1Request,
    IPv4Header,
    LinearRegex,
    LogSafeText,
    SecError,
    Secret,
    TlsClientHello,
    UdpHeader,
    dns_build_name,
    dns_parse_name,
    explicit_eq,
    internet_checksum,
    parse_pcap,
    parse_pcapng,
    reveal,
    safe_exec,
)
from wimp.typecheck import check_program, check_source

ROOT = Path(__file__).resolve().parent.parent


def _enc_label(s: str) -> bytes:
    b = s.encode("ascii")
    return bytes([len(b)]) + b


def _make_dns_query(name_wire: bytes, *, qid: int = 0x1234, flags: int = 0x0120, qd: int = 1) -> bytes:
    return struct.pack("!HHHHHH", qid, flags, qd, 0, 0, 0) + name_wire + struct.pack("!HH", 1, 1)


def _make_ipv4(src: bytes, dst: bytes, payload: bytes, proto: int = 17, *, corrupt_csum: bool = False) -> bytes:
    hdr = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0, src, dst))
    csum = internet_checksum(bytes(hdr))
    if corrupt_csum:
        csum ^= 0xFFFF
    struct.pack_into("!H", hdr, 10, csum)
    return bytes(hdr) + payload


def _make_tls_client_hello(exts: list[tuple[int, bytes]] | None = None) -> bytes:
    ext_bytes = bytearray()
    if exts is not None:
        inner = bytearray()
        for et, ev in exts:
            inner.extend(struct.pack("!HH", et, len(ev)) + ev)
        ext_bytes.extend(struct.pack("!H", len(inner)) + inner)
    body = (
        struct.pack("!H", 0x0303)
        + b"\xaa" * 32
        + b"\x04abcd"
        + struct.pack("!HHH", 4, 0x1301, 0x1302)
        + b"\x01\x00"
        + bytes(ext_bytes)
    )
    hs = bytes([0x01, (len(body) >> 16) & 0xFF, (len(body) >> 8) & 0xFF, len(body) & 0xFF]) + body
    return struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs


class TestCompilerNegativeRules(unittest.TestCase):
    def _assert_error(self, code: str, src: str, **kw) -> None:
        res = check_source(src, "test.wsec", **kw)
        codes = [d.code for d in res.diagnostics]
        self.assertFalse(res.ok, f"expected {code}, but compiled OK: {src}")
        self.assertIn(code, codes, f"expected {code}, got {codes} for:\n{src}")

    def test_sec001_no_general_trust_cast(self):
        self._assert_error("SEC001", "guard f(x: ?bytes) { let y = trust(x) }")

    def test_sec002_untrusted_assign_to_typed(self):
        self._assert_error("SEC002", "guard f(x: ?bytes) { let y: Hostname = x }")

    def test_sec003_exec_shell_and_nonliteral(self):
        self._assert_error("SEC003", 'guard f() { exec_shell("ls") }')
        self._assert_error("SEC003", 'guard f(p: str) { sink exec p ["-a"] }')
        self._assert_error("SEC003", 'guard f() { sink exec "/bin/sh" ["-c", "id"] }')

    def test_sec004_exec_untrusted_arg(self):
        self._assert_error("SEC004", 'guard f(x: ?bytes) { sink exec "/usr/bin/dig" ["-q", x] }')

    def test_sec005_log_print_csv_injection(self):
        self._assert_error("SEC005", "guard f(x: ?str) { sink log x }")
        self._assert_error("SEC005", "guard f(x: ?str) { sink print x }")
        self._assert_error("SEC005", "guard f(x: ?str) { sink csv x }")

    def test_sec007_fs_open_requires_confined_path(self):
        self._assert_error("SEC007", "guard f(d: Dir, p: ?str) { fs.open(d, p) }")

    def test_sec008_endianness_mismatch(self):
        self._assert_error("SEC008", "guard f(a: be16, b: le16) { let c = a + b }")
        self._assert_error("SEC008", "guard f(a: be16) { let c: u16 = a }")

    def test_sec010_secret_output_and_validators(self):
        self._assert_error("SEC010", 'guard f() { let k: !bytes = env.secret("K"); sink print k }')
        self._assert_error("SEC010", 'guard f() { let k: !bytes = env.secret("K"); sink log k }')
        self._assert_error("SEC010", 'guard f() { let k: !bytes = env.secret("K"); panic(k) }')
        self._assert_error("SEC010", 'guard f() { let k: !bytes = env.secret("K"); k |> verify Hostname }')

    def test_sec011_secret_concat(self):
        self._assert_error("SEC011", 'guard f() { let k: !bytes = env.secret("K"); let s = "key=" + k }')

    def test_sec012_secret_comparison(self):
        self._assert_error("SEC012", 'guard f(o: bytes) { let k: !bytes = env.secret("K"); let b = k == o }')

    def test_sec013_secret_branch_and_match(self):
        self._assert_error("SEC013", 'guard f() { let k: !bytes = env.secret("K"); if k { sink print "x" } }')
        self._assert_error("SEC013", 'guard f() { let k: !bytes = env.secret("K"); match k { _ => sink print "x" } }')
        self._assert_error("SEC013", 'guard f(b: bool) { let k: !bytes = env.secret("K"); let c = b && k }')

    def test_sec014_secret_index(self):
        self._assert_error("SEC014", 'guard f(sbox: bytes) { let k: !bytes = env.secret("K"); let v = sbox[k] }')

    def test_sec015_secret_div_mod_shift_len(self):
        self._assert_error("SEC015", 'guard f() { let k: !bytes = env.secret("K"); let v = 100 / k }')
        self._assert_error("SEC015", 'guard f() { let k: !bytes = env.secret("K"); let v = k % 7 }')
        self._assert_error("SEC015", 'guard f() { let k: !bytes = env.secret("K"); let v = 1 << k }')
        self._assert_error("SEC015", "wire P [be] { n: !u16\n data: bytes[n] }")

    def test_sec016_secret_strip_and_clone(self):
        self._assert_error("SEC016", 'guard f() { let k: !bytes = env.secret("K"); let x: bytes = k }')
        self._assert_error("SEC016", 'guard f() { let k: !bytes = env.secret("K"); let x = k.clone() }')

    def test_sec018_secret_derive_banned(self):
        self._assert_error("SEC018", "@derive(Debug)\nstruct Creds { key: !bytes }")
        self._assert_error("SEC018", "@derive(Serialize)\nstruct Creds { key: !bytes }")
        self._assert_error("SEC018", "@derive(Copy)\nstruct Creds { @redact key: !bytes }")

    def test_sec019_reveal_requires_reason(self):
        self._assert_error("SEC019", 'guard f() { let k: !bytes = env.secret("K"); unseal k because "" }')

    def test_sec020_reveal_allowlist(self):
        self._assert_error(
            "SEC020",
            'guard bad() { let k: !bytes = env.secret("K"); unseal k because "test" }',
            reveal_allowlist={"auth_send"},
        )

    def test_sec021_ffi_outside_unsafe(self):
        self._assert_error("SEC021", "guard f() { ffi.call_c(1) }")

    def test_sec024_packet_repeat_without_budget(self):
        self._assert_error("SEC024", "wire Bad [be] { repeat { b: u8 } }")

    def test_sec025_duplicate_packet_field(self):
        self._assert_error("SEC025", "wire Bad [be] { a: u8\n a: u16 }")

    def test_legacy_syntax_rejected_with_hints(self):
        cases = [
            ("packet P [be] { a: u8 }", "SEC911"),
            ("fn f() {}", "SEC911"),
            ("wire P (be) { a: u8 }", "SEC910"),
            ("wire P [big_endian] { a: u8 }", "SEC912"),
            ("wire P [little_endian] { a: u8 }", "SEC912"),
            ("wire P [be, expand_budget = 64] { a: u8 }", "SEC912"),
            ("guard f(x: untrusted bytes) {}", "SEC910"),
            ("guard f(k: secret bytes) {}", "SEC910"),
            ('guard f() { secret k = env.secret("K") }', "SEC910"),
            ('guard f(k: !bytes) { reveal(k, reason: "x") }', "SEC911"),
        ]
        for src, code in cases:
            with self.assertRaises(CompileError, msg=f"expected {code} for {src!r}") as ctx:
                parse(src, "legacy.wimp")
            self.assertEqual(ctx.exception.diagnostics[0].code, code)

    def test_sec900_compiler_size_limit(self):
        with self.assertRaises(CompileError) as ctx:
            parse(" " * 1_100_000, "huge.wsec")
        self.assertEqual(ctx.exception.diagnostics[0].code, "SEC900")

    def test_sec906_compiler_depth_limit(self):
        deep = "guard f() { " + ("if true { " * 80) + 'sink print "x"' + (" }" * 80) + " }"
        with self.assertRaises(CompileError) as ctx:
            parse(deep, "deep.wsec")
        self.assertEqual(ctx.exception.diagnostics[0].code, "SEC906")


class TestCompilerPositiveAndCli(unittest.TestCase):
    def test_dns_spec_checks_clean_with_scalar_lattice(self):
        src = (ROOT / "specs" / "dns.wimp").read_text(encoding="utf-8")
        res = check_source(src, "specs/dns.wimp")
        self.assertTrue(res.ok, "\n".join(d.format() for d in res.diagnostics))
        manifest = res.audit_manifest("specs/dns.wimp")
        self.assertEqual(manifest["counts"]["exec"], 1)
        self.assertEqual(manifest["counts"]["packet"], 3)

    def test_redacted_secret_derive_debug_allowed(self):
        src = "@derive(Debug, Display)\nstruct Creds { @redact key: !bytes }"
        res = check_source(src, "ok.wsec")
        self.assertTrue(res.ok)

    def test_unsafe_ffi_allowed_and_audited(self):
        src = 'guard f() { unsafe { let r = ffi.call_c(1); let s = r |> verify LogSafeText; sink print s } }'
        res = check_source(src, "ffi.wsec")
        self.assertTrue(res.ok)
        self.assertEqual(res.audit_manifest("ffi.wsec")["counts"]["unsafe"], 1)
        self.assertEqual(res.audit_manifest("ffi.wsec")["counts"]["ffi"], 1)

    def test_explicit_eq_emits_non_ct_warning(self):
        src = 'guard f(b: !bytes) { let a: !bytes = env.secret("A"); let ok = explicit_eq(a, b) }'
        res = check_source(src, "eq.wsec")
        self.assertTrue(res.ok)
        self.assertIn("SEC017", [d.code for d in res.diagnostics])

    def test_demo_script_runs_and_sanitizes(self):
        src = (ROOT / "specs" / "demo.wimp").read_text(encoding="utf-8")
        prog = parse(src, "specs/demo.wimp")
        res = check_program(prog)
        self.assertTrue(res.ok)
        _, lines = run_main(prog, env_vars={"DEMO_API_KEY": "super-secret"})
        self.assertEqual(lines[0], "[INFO] safe-banner  injected")
        self.assertEqual(lines[1], "example.com")
        self.assertEqual(lines[2], "'=CMD|' /C calc'!A0")
        self.assertNotIn("super-secret", "\n".join(lines))

    def test_codegen_reproducible_and_sarif(self):
        src = (ROOT / "specs" / "dns.wimp").read_text(encoding="utf-8")
        prog = parse(src, "specs/dns.wimp")
        res = check_program(prog)
        r1 = emit_rust(prog, res)
        r2 = emit_rust(prog, res)
        self.assertEqual(r1, r2)  # byte-identical reproducible codegen
        self.assertIn("catch_unwind", r1["src/lib.rs"])
        self.assertIn("wimp_free_buf", r1["src/lib.rs"])
        c_files = emit_c_header(prog, res)
        self.assertIn("wimp_dns_validate_query", c_files["wimp_gen.h"])
        sarif = res.to_sarif("specs/dns.wimp")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)

        with tempfile.TemporaryDirectory() as td:
            py_files = emit_python_wrapper(prog, res)
            write_artifacts(td, py_files)
            import importlib.util
            spec = importlib.util.spec_from_file_location("wimp_gen", Path(td) / "wimp_gen.py")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            q = _make_dns_query(_enc_label("example") + _enc_label("com") + b"\x00")
            self.assertEqual(mod.validate_dns_query(q).value, "example.com")
            with self.assertRaises(TypeError):
                mod.validate_dns_query(bytearray(q))  # mutable buffer rejected!

    def test_cli_smoke(self):
        self.assertEqual(cli_main(["spec-list"]), 0)
        self.assertEqual(cli_main(["check", str(ROOT / "specs" / "dns.wimp")]), 0)
        self.assertEqual(cli_main(["audit", str(ROOT / "specs" / "dns.wimp"), "--format", "sarif"]), 0)


class TestRuntimeProtocolsAndSinks(unittest.TestCase):
    def test_dns_full_matrix(self):
        hdr = b"\x00" * 12
        vs: set[int] = set()
        m = hdr + _enc_label("example") + _enc_label("com") + b"\x00" + _enc_label("www") + b"\xc0\x0c" + _enc_label("a") + b"\xc0\x19"
        self.assertEqual(Hostname.parse(dns_parse_name(m, 12, valid_starts=vs)[0]).value, "example.com")
        self.assertEqual(Hostname.parse(dns_parse_name(m, 25, valid_starts=vs)[0]).value, "www.example.com")
        self.assertEqual(Hostname.parse(dns_parse_name(m, 31, valid_starts=vs)[0]).value, "a.www.example.com")

        # Strict mode rejects compression pointers
        with self.assertRaises(SecError):
            dns_parse_name(m, 25, valid_starts=vs, strict=True)

        # Mid-label spoof rejected with valid_starts
        m_mid = hdr + b"\x07\x01x\x03foo\x00\x00\xc0\x0d"
        vsm: set[int] = set()
        dns_parse_name(m_mid, 12, valid_starts=vsm)
        with self.assertRaises(SecError):
            dns_parse_name(m_mid, 21, valid_starts=vsm)

        # Header pointer, self/fwd/loop, reserved, 256-byte, negative pos, compression bomb
        with self.assertRaises(SecError):
            dns_parse_name(b"\x01a\x00" + b"\x00" * 9 + b"\xc0\x00", 12, valid_starts={0})
        for bad in (hdr + b"\xc0\x0c", hdr + b"\xc0\x0e\x00", hdr + _enc_label("a") + b"\xc0\x0c", hdr + b"\x40", hdr + b"\x80", hdr + b"\x05ab"):
            with self.assertRaises(SecError):
                dns_parse_name(bad, 12, valid_starts=set())
        with self.assertRaises(SecError):
            dns_parse_name(m, -1, valid_starts=set())
        m255 = hdr + _enc_label("a" * 63) + _enc_label("b" * 63) + _enc_label("c" * 63) + _enc_label("d" * 61) + b"\x00"
        self.assertEqual(len(Hostname.parse(dns_parse_name(m255, 12)[0]).value), 253)
        m256 = hdr + _enc_label("a" * 63) + _enc_label("b" * 63) + _enc_label("c" * 63) + _enc_label("d" * 62) + b"\x00"
        with self.assertRaises(SecError):
            dns_parse_name(m256, 12)

        # Full DnsMessage strict round-trip + raw_preserving
        q = _make_dns_query(_enc_label("example") + _enc_label("com") + b"\x00")
        parsed = DnsMessage.parse(q, mode="strict")
        self.assertEqual(parsed.build(), q)
        with self.assertRaises(SecError):
            DnsMessage.parse(q + b"\x99", mode="strict")  # trailing byte rejected
        # Compression bomb via DnsMessage.parse
        bomb_hdr = struct.pack("!HHHHHH", 1, 0x0100, 1, 10, 0, 0)
        bomb = bytearray(bomb_hdr + _enc_label("a") + b"\x00\x00\x01\x00\x01")
        # Add 10 RRs referencing earlier chain
        prev = 12
        for _ in range(10):
            bomb.extend(bytes([0xC0 | (prev >> 8), prev & 0xFF]) + struct.pack("!HHIH", 16, 1, 60, 0))
        with self.assertRaises(SecError):
            DnsMessage.parse(bytes(bomb), expand_budget=20)
        # Giant qdcount DoS
        with self.assertRaises(SecError):
            DnsMessage.parse(struct.pack("!HHHHHH", 1, 0, 65535, 0, 0, 0))

    def test_pcap_and_pcapng(self):
        ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        pkt = b"\x01\x02\x03\x04"
        rec = struct.pack("<IIII", 100, 200, len(pkt), len(pkt)) + pkt
        net, pkts = parse_pcap(ghdr + rec)
        self.assertEqual(net, 1)
        self.assertEqual(pkts[0].data, pkt)
        # Giant incl_len rejected
        bad_rec = struct.pack("<IIII", 100, 200, 0xFFFFFFFF, 4) + pkt
        with self.assertRaises(SecError):
            parse_pcap(ghdr + bad_rec)
        # Valid pcapng SHB
        shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        blen = 12 + len(shb_body)
        shb = struct.pack("<II", 0x0A0D0D0A, blen) + shb_body + struct.pack("<I", blen)
        blocks = parse_pcapng(shb)
        self.assertEqual(blocks[0][0], 0x0A0D0D0A)
        # Mismatched trailer length rejected
        with self.assertRaises(SecError):
            parse_pcapng(shb[:-4] + struct.pack("<I", blen + 4))

    def test_ipv4_and_udp(self):
        udp = UdpHeader(12345, 53, 0, 0, b"hi").build()
        u = UdpHeader.parse(udp)
        self.assertEqual(u.payload, b"hi")
        with self.assertRaises(SecError):
            UdpHeader.parse(udp + b"\x00")
        ip_raw = _make_ipv4(b"\x7f\x00\x00\x01", b"\x7f\x00\x00\x01", udp)
        ip, hlen = IPv4Header.parse(ip_raw, verify_checksum=True)
        self.assertEqual(hlen, 20)
        self.assertEqual(ip.protocol, 17)
        bad_ip = _make_ipv4(b"\x7f\x00\x00\x01", b"\x7f\x00\x00\x01", udp, corrupt_csum=True)
        with self.assertRaises(SecError):
            IPv4Header.parse(bad_ip, verify_checksum=True)

    def test_http1_smuggling_hardening(self):
        ok = Http1Request.parse(b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello")
        self.assertEqual(ok.body, b"hello")
        ch = Http1Request.parse(b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
        self.assertEqual(ch.body, b"hello")
        attacks = [
            b"POST / HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",  # CL+TE
            b"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",  # dup CL
            b"GET / HTTP/1.1\r\nHost : a\r\n\r\n",  # space before colon
            b"GET / HTTP/1.1\r\nHost: a\nX: b\r\n\r\n",  # bare LF
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\nSMUGGLED",  # trailing bytes
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nEXTRA",  # chunk trailing
            b"POST / HTTP/1.1\r\nContent-Length: \xb3\r\n\r\nhello",  # Kaggle fuzz regression: Latin-1 superscript ³
            b"POST / HTTP/1.1\r\nContent-Length: \r\n\r\n",  # empty Content-Length
            b"POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\nhello",  # signed Content-Length
        ]
        for atk in attacks:
            with self.assertRaises(SecError, msg=f"failed to reject smuggling: {atk!r}"):
                Http1Request.parse(atk)

    def test_tls_client_hello(self):
        ok_ch = _make_tls_client_hello([(0x0000, b"sni"), (0x002B, b"\x02\x03\x04")])
        parsed = TlsClientHello.parse(ok_ch)
        self.assertEqual(parsed.cipher_suites, [0x1301, 0x1302])
        self.assertEqual(len(parsed.extensions), 2)
        with self.assertRaises(SecError):
            TlsClientHello.parse(_make_tls_client_hello([(0x0000, b"a"), (0x0000, b"b")]))  # dup ext
        with self.assertRaises(SecError):
            TlsClientHello.parse(ok_ch + b"\x00")  # trailing
        with self.assertRaises(SecError):
            TlsClientHello.parse(ok_ch[:-2])  # truncated

    def test_sinks_secret_and_confined_path(self):
        # Hostname blocks dig -f / @ / + / _ / trailing dot
        self.assertEqual(Hostname.parse("example.com").value, "example.com")
        for bad in ("-f/etc/passwd", "@evil.example", "+short", "-a.com", "a-.com", "a_b.com", "example.com.", ""):
            with self.assertRaises(SecError):
                Hostname.parse(bad)
        # ConfinedPath + open_beneath
        for badp in ("/etc/passwd", "../x", "a/../b", "a\\b", "C:/x", "a\x00b", ""):
            with self.assertRaises(SecError):
                ConfinedPath.parse(badp)
        with tempfile.TemporaryDirectory() as td:
            sub = Path(td) / "sub"
            sub.mkdir()
            (sub / "ok.txt").write_bytes(b"hello")
            cp = ConfinedPath.parse("sub/ok.txt")
            with cp.open_beneath(td, "rb") as fh:
                self.assertEqual(fh.read(), b"hello")
        # LogSafeText & CsvSafeCell
        self.assertNotIn("\x1b", LogSafeText.sanitize("a\x1b[31m\r\nb").value)
        self.assertTrue(CsvSafeCell.sanitize("=SUM(A1:A2)").value.startswith("'="))
        # Secret runtime traps
        s1, s2 = Secret(b"tok1"), Secret(b"tok1")
        self.assertEqual(repr(s1), "Secret(<REDACTED>)")
        with self.assertRaises(SecError):
            str(s1)
        with self.assertRaises(SecError):
            _ = (s1 == s2)
        with self.assertRaises(SecError):
            hash(s1)
        with self.assertRaises(SecError):
            bool(s1)
        with self.assertRaises(SecError):
            reveal(s1, reason="   ")
        self.assertEqual(reveal(s1, reason="test"), b"tok1")
        self.assertTrue(explicit_eq(s1, s2))
        # safe_exec blocks shell
        with self.assertRaises(SecError):
            safe_exec("/bin/sh", ["-c", "echo hi"])
        with self.assertRaises(SecError):
            safe_exec("/usr/bin/dig", [b"-f/etc/passwd"])  # type: ignore[list-item]

    def test_linear_regex_no_redos(self):
        rx = LinearRegex("(a+)+")
        self.assertTrue(rx.fullmatch("a" * 20))
        self.assertFalse(rx.fullmatch("a" * 20 + "b"))
        t0 = time.perf_counter()
        self.assertFalse(rx.fullmatch("a" * 150 + "!"))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 100.0, f"LinearRegex too slow: {elapsed_ms:.1f} ms")


class TestFuzzing(unittest.TestCase):
    def test_parser_mutation_fuzz_5000(self):
        rng = random.Random(20261229)
        base_dns = _make_dns_query(_enc_label("example") + _enc_label("com") + b"\x00")
        base_http = b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
        base_tls = _make_tls_client_hello([(0, b"x")])
        parsers = [
            lambda b: DnsMessage.parse(b, expand_budget=2048),
            lambda b: parse_pcap(b, max_packets=50, max_snaplen=4096),
            lambda b: parse_pcapng(b, max_blocks=50, max_block_len=4096),
            lambda b: IPv4Header.parse(b, verify_checksum=True),
            lambda b: UdpHeader.parse(b),
            lambda b: Http1Request.parse(b, max_header_bytes=2048, max_body_bytes=4096),
            lambda b: TlsClientHello.parse(b, max_extensions=16),
        ]
        seeds = [base_dns, base_http, base_tls]
        for i in range(5000):
            if i % 2 == 0:
                buf = bytearray(rng.choice(seeds))
                for _ in range(rng.randint(1, 5)):
                    if buf:
                        buf[rng.randrange(len(buf))] = rng.randrange(256)
                if rng.random() < 0.3 and len(buf) > 1:
                    buf = buf[: rng.randint(0, len(buf) - 1)]
                data = bytes(buf)
            else:
                data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 128)))
            fn = parsers[i % len(parsers)]
            try:
                fn(data)
            except SecError:
                pass
            except Exception as exc:
                self.fail(f"unexpected exception {type(exc).__name__}: {exc} on input len={len(data)}")

    def test_compiler_fuzz_1000(self):
        rng = random.Random(42)
        toks = ["wire", "guard", "struct", "let", "unseal", "because", "sink", "unsafe",
                "|>", "parse", "verify", "?bytes", "!bytes", "exec", "log", "print", "csv",
                "match", "if", "else", "repeat", "end", "reject", "(", ")", "{", "}", "[", "]",
                ":", ",", ";", "=", "==", "!=", "+", "-", "/", "%", "->", "=>", "?", "!", "@",
                "be", "le", "cap", "strict", "a", "b", "u16", "be16", "bytes", "0x10", "0b11", '"hi"', "_"]
        for _ in range(1000):
            src = " ".join(rng.choice(toks) for _ in range(rng.randint(1, 30)))
            try:
                check_source(src, "fuzz.wsec")
            except CompileError:
                pass
            except Exception as exc:
                self.fail(f"compiler crashed ({type(exc).__name__}: {exc}) on: {src!r}")


if __name__ == "__main__":
    unittest.main()
