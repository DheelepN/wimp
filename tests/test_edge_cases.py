"""Expanded edge-case tests: L2-L4, DNS RDATA/EDNS0, HTTP/1.1 RFC 9112, TLS SNI, sinks, regex, compiler."""

from __future__ import annotations

import struct
import time
import unittest
from pathlib import Path

from wimp.diagnostics import CompileError
from wimp.parser import parse
from wimp.runtime import (
    ConfinedPath,
    CsvSafeCell,
    DnsMessage,
    EthFrame,
    Hostname,
    Http1Request,
    IPv4Header,
    LinearRegex,
    LogSafeText,
    SecError,
    TcpHeader,
    TlsClientHello,
    UdpHeader,
    dns_build_name,
    dns_parse_name,
    internet_checksum,
    parse_pcap,
    parse_pcapng,
    tls_extract_sni,
    udp_checksum_ipv4,
)
from wimp.typecheck import check_source

ROOT = Path(__file__).resolve().parent.parent


def _enc(s: str) -> bytes:
    b = s.encode("ascii")
    return bytes([len(b)]) + b


def _make_tls(exts: list[tuple[int, bytes]] | None = None, *, sid: bytes = b"\x01\x02", ciphers: list[int] | None = None) -> bytes:
    if ciphers is None:
        ciphers = [0x0A0A, 0x1301, 0x1302]  # includes GREASE value 0x0a0a
    ext_b = bytearray()
    if exts is not None:
        inner = bytearray()
        for et, ev in exts:
            inner.extend(struct.pack("!HH", et, len(ev)) + ev)
        ext_b.extend(struct.pack("!H", len(inner)) + inner)
    cs_b = b"".join(struct.pack("!H", c) for c in ciphers)
    body = (
        struct.pack("!H", 0x0303)
        + b"\x55" * 32
        + bytes([len(sid)]) + sid
        + struct.pack("!H", len(cs_b)) + cs_b
        + b"\x01\x00"
        + bytes(ext_b)
    )
    hs = bytes([0x01, (len(body) >> 16) & 0xFF, (len(body) >> 8) & 0xFF, len(body) & 0xFF]) + body
    return struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs


def _sni_ext(host: bytes, *, dup: bool = False) -> bytes:
    entry = bytes([0]) + struct.pack("!H", len(host)) + host
    lst = entry + (entry if dup else b"")
    return struct.pack("!H", len(lst)) + lst


class TestExpandedEdgeCases(unittest.TestCase):
    def test_all_core_sec_specs_check_clean(self):
        spec_files = sorted(list((ROOT / "specs").glob("*.wsec")) + list((ROOT / "specs").glob("*.wimp")))
        self.assertGreaterEqual(len(spec_files), 27)
        for sf in spec_files:
            res = check_source(sf.read_text(encoding="utf-8"), str(sf))
            self.assertTrue(res.ok, f"{sf.name} failed:\n" + "\n".join(d.format() for d in res.diagnostics))

    def test_ethernet_vlan_tcp_and_udp_pseudo_checksum(self):
        eth = b"\xff" * 6 + b"\x11" * 6 + struct.pack("!H", 0x0800) + b"payload"
        f = EthFrame.parse(eth)
        self.assertIsNone(f.vlan_tci)
        self.assertEqual(f.ethertype, 0x0800)
        self.assertEqual(f.payload, b"payload")
        vlan = b"\xff" * 6 + b"\x11" * 6 + struct.pack("!HHH", 0x8100, 0x0064, 0x0800) + b"vp"
        fv = EthFrame.parse(vlan)
        self.assertEqual(fv.vlan_tci, 100)
        self.assertEqual(fv.payload, b"vp")
        with self.assertRaises(SecError):
            EthFrame.parse(b"\x00" * 13)
        with self.assertRaises(SecError):
            EthFrame.parse(b"\xff" * 6 + b"\x11" * 6 + struct.pack("!H", 0x8100) + b"\x00\x01")

        # TCP header with 4-byte options (doff=6 => 24 bytes)
        tcp_raw = struct.pack("!HHIIBBHHH", 443, 51234, 1, 2, 0x60, 0x12, 65535, 0, 0) + b"\x02\x04\x05\xb4" + b"data"
        t = TcpHeader.parse(tcp_raw)
        self.assertEqual(t.data_offset, 6)
        self.assertEqual(t.options, b"\x02\x04\x05\xb4")
        self.assertEqual(t.payload, b"data")
        with self.assertRaises(SecError):
            TcpHeader.parse(b"\x00" * 19)
        with self.assertRaises(SecError):
            TcpHeader.parse(struct.pack("!HHIIBBHHH", 1, 2, 0, 0, 0x40, 0, 0, 0, 0))  # doff=4
        with self.assertRaises(SecError):
            TcpHeader.parse(struct.pack("!HHIIBBHHH", 1, 2, 0, 0, 0xF0, 0, 0, 0, 0))  # truncated opts

        # UDP pseudo-header checksum (odd-length payload!)
        src, dst = b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02"
        udp0 = UdpHeader(1000, 53, 0, 0, b"abc").build()
        csum = udp_checksum_ipv4(src, dst, udp0)
        udp_good = UdpHeader(1000, 53, 0, csum, b"abc").build()
        self.assertEqual(udp_checksum_ipv4(src, dst, udp_good), 0)

    def test_dns_rdata_pointer_isolation_and_modes(self):
        # RR1 has RDATA containing "\x01a\x00" at absolute offset 27; RR2 tries to jump into RR1's RDATA -> MUST reject!
        hdr = struct.pack("!HHHHHH", 1, 0x0120, 0, 2, 0, 0)
        rr1 = _enc("x") + b"\x00" + struct.pack("!HHIH", 16, 1, 60, 3) + b"\x01a\x00"
        # Offsets: hdr=0..11, rr1 name=12..14, meta=15..24, rdata=25..27 -> jump to 25!
        rr2 = bytes([0xC0, 25]) + struct.pack("!HHIH", 16, 1, 60, 0)
        with self.assertRaises(SecError):
            DnsMessage.parse(hdr + rr1 + rr2)

        # Raw-preserving vs canonical_build round-trip
        hdr_c = struct.pack("!HHHHHH", 7, 0x0120, 2, 0, 0, 0)
        q1 = _enc("example") + _enc("com") + b"\x00" + struct.pack("!HH", 1, 1)
        q2 = _enc("www") + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
        raw_msg = hdr_c + q1 + q2
        rp = DnsMessage.parse(raw_msg, mode="raw_preserving")
        self.assertEqual(rp.build(use_raw=True), raw_msg)
        self.assertNotEqual(rp.build(use_raw=False), raw_msg)  # canonical build expands compression
        self.assertEqual(len(rp.build(use_raw=False)), len(raw_msg) + 11)  # replaced 2B ptr with 13B "example.com\0"

        # EDNS0 OPT record (type 41) & root qname & Z/CD/AD flags preserved
        hdr_e = struct.pack("!HHHHHH", 9, 0x0170, 1, 0, 0, 1)  # RD=1, Z=1, AD=1, CD=1
        qe = b"\x00" + struct.pack("!HH", 1, 1)
        opt = b"\x00" + struct.pack("!HHIH", 41, 4096, 0, 0)
        parsed_e = DnsMessage.parse(hdr_e + qe + opt)
        self.assertEqual((parsed_e.header.z, parsed_e.header.ad, parsed_e.header.cd), (1, 1, 1))
        self.assertEqual(parsed_e.answers[0].rtype, 41)

        # Label builder limits
        self.assertEqual(len(dns_build_name([b"a" * 63])), 65)
        with self.assertRaises(SecError):
            dns_build_name([b""])
        with self.assertRaises(SecError):
            dns_build_name([b"a" * 64])
        # Truncated 1-byte pointer
        with self.assertRaises(SecError):
            dns_parse_name(b"\x00" * 12 + b"\xc0", 12)

    def test_http1_strict_rfc9112_edge_cases(self):
        # HTTP/1.0 allowed without Host; HTTP/1.1 requires exactly one Host
        self.assertEqual(Http1Request.parse(b"GET / HTTP/1.0\r\n\r\n").method, "GET")
        self.assertEqual(Http1Request.parse(b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n").body, b"")
        self.assertEqual(Http1Request.parse(b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: CHUNKED\r\n\r\na\r\n0123456789\r\n0\r\n\r\n").body, b"0123456789")
        bad_reqs = [
            b"GET / HTTP/1.1\r\n\r\n",  # missing Host
            b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",  # dup Host
            b"GET / HTTP/1.1\r\nHost: a\r\n continued: v\r\n\r\n",  # obs-fold
            b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: identity\r\nContent-Length: 0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\x07\r\n\r\n",  # BEL CTL in value
            b"GET / HTTP/1.1\r\nHost: a\x7f\r\n\r\n",  # DEL CTL in value
            b" GET / HTTP/1.1\r\nHost: a\r\n\r\n",  # leading space
            b"GET / HTTP/2.0\r\nHost: a\r\n\r\n",  # unsupported version
            b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 0x5\r\n\r\nhello",
            b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5_0\r\n\r\n" + b"a" * 50,
            b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n" + b"0" * 20 + b"\r\n\r\n",
        ]
        for br in bad_reqs:
            with self.assertRaises(SecError, msg=f"HTTP/1.1 failed to reject: {br!r}"):
                Http1Request.parse(br)
        # HTAB in header value allowed per RFC 9112
        self.assertEqual(Http1Request.parse(b"GET / HTTP/1.1\r\nHost: a\r\nX-Test: a\tb\r\n\r\n").headers[1][1], "a\tb")

    def test_tls_sni_and_rfc8446_bounds(self):
        ch = _make_tls([(0x0000, _sni_ext(b"api.example.com")), (0x002B, b"\x02\x03\x04")])
        parsed = TlsClientHello.parse(ch)
        self.assertIn(0x0A0A, parsed.cipher_suites)  # GREASE preserved
        self.assertEqual(tls_extract_sni(parsed).value, "api.example.com")
        self.assertIsNone(tls_extract_sni(TlsClientHello.parse(_make_tls([]))))
        # Reject malicious SNI (-f/etc/passwd)
        with self.assertRaises(SecError):
            tls_extract_sni(TlsClientHello.parse(_make_tls([(0x0000, _sni_ext(b"-f/etc/passwd"))])))
        # Reject duplicate SNI host_name entry
        with self.assertRaises(SecError):
            tls_extract_sni(TlsClientHello.parse(_make_tls([(0x0000, _sni_ext(b"a.com", dup=True))])))
        # Record length > 16384 rejected
        with self.assertRaises(SecError):
            TlsClientHello.parse(struct.pack("!BHH", 0x16, 0x0301, 16385) + b"\x00" * 16385)
        # session_id > 32 rejected
        with self.assertRaises(SecError):
            TlsClientHello.parse(_make_tls([], sid=b"\x01" * 33))
        # empty cipher_suites rejected
        with self.assertRaises(SecError):
            TlsClientHello.parse(_make_tls([], ciphers=[]))

    def test_sinks_trojan_source_windows_reserved_and_regex(self):
        # Hostname boundaries & Unicode/homograph rejection
        self.assertEqual(Hostname.parse("a" * 63 + ".com").value, "a" * 63 + ".com")
        with self.assertRaises(SecError):
            Hostname.parse("a" * 64 + ".com")
        with self.assertRaises(SecError):
            Hostname.parse("\u0430.com")  # Cyrillic 'а' homograph!
        # Windows reserved device names & trailing dot/space
        for badp in ("CON", "con.txt", "NUL", "aux.log", "COM1", "lpt9.dat", "foo.", "foo ", "a//b", "a/./b"):
            with self.assertRaises(SecError, msg=f"ConfinedPath failed to reject: {badp!r}"):
                ConfinedPath.parse(badp)
        # LogSafeText strips Trojan Source bidi overrides + OSC + CSI + DEL
        cleaned = LogSafeText.sanitize("ok\u202e\u2066\x1b]0;title\x07\x1b[31m\x7f!").value
        self.assertEqual(cleaned, "ok !")
        # CsvSafeCell catches leading space + formula
        self.assertTrue(CsvSafeCell.sanitize("  =cmd").value.startswith("'"))
        self.assertEqual(CsvSafeCell.sanitize(42).value, "42")
        # LinearRegex edge cases
        self.assertTrue(LinearRegex("").fullmatch(""))
        self.assertFalse(LinearRegex(".").fullmatch("\n"))
        self.assertTrue(LinearRegex(r"\+\(\.").fullmatch("+(."))
        t0 = time.perf_counter()
        self.assertFalse(LinearRegex("(a|a?)+").fullmatch("a" * 200 + "!"))
        self.assertLess((time.perf_counter() - t0) * 1000.0, 100.0)
        for bad_rx in ("(a", "a)", "a\\", "a" * 257):
            with self.assertRaises(SecError):
                LinearRegex(bad_rx)

    def test_compiler_transitive_and_scoping_edge_cases(self):
        # Transitive secret flow across 3 vars
        r = check_source('guard f() { let a: !bytes = env.secret("A"); let b = a; let c = b + 1; sink print c }')
        self.assertFalse(r.ok)
        self.assertIn("SEC010", [d.code for d in r.diagnostics])
        # Nested unsafe exits cleanly back to safe mode
        r2 = check_source("guard f() { unsafe { unsafe { ffi.a(1) } ffi.b(2) } ffi.c(3) }")
        self.assertFalse(r2.ok)
        self.assertEqual([d.code for d in r2.diagnostics], ["SEC021"])
        # Non-literal unseal reason rejected
        r3 = check_source('guard f(why: str) { let k: !bytes = env.secret("K"); unseal k because why }')
        self.assertIn("SEC019", [d.code for d in r3.diagnostics])
        # Duplicate decls & lexer errors
        self.assertIn("SEC030", [d.code for d in check_source("guard a() {} guard a() {}").diagnostics])
        for bad_src, code in [('guard f() { let s = "a\\z" }', "SEC901"), ("/* unterminated", "SEC902"),
                              ('guard f() { let s = "hi\n" }', "SEC903"), ("guard f() { let x = 0x }", "SEC904"),
                              ("guard f() { let x = $ }", "SEC905")]:
            with self.assertRaises(CompileError) as ctx:
                parse(bad_src, "bad.wsec")
            self.assertEqual(ctx.exception.diagnostics[0].code, code)

    def test_pcap_nanosecond_and_version_edge_cases(self):
        # Big-endian nanosecond PCAP magic
        ghdr = struct.pack(">IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
        pkt = b"\xaa\xbb"
        rec = struct.pack(">IIII", 1, 999999999, 2, 2) + pkt
        net, pkts = parse_pcap(ghdr + rec)
        self.assertEqual(net, 1)
        self.assertEqual(pkts[0].data, pkt)
        with self.assertRaises(SecError):
            parse_pcap(ghdr[:23])
        with self.assertRaises(SecError):
            parse_pcap(ghdr + rec[:15])
        # PCAPNG unknown block type with valid length/trailer accepted cleanly
        unk = struct.pack("<II", 0xDEADBEEF, 16) + b"\x01\x02\x03\x04" + struct.pack("<I", 16)
        self.assertEqual(parse_pcapng(unk)[0][0], 0xDEADBEEF)
        with self.assertRaises(SecError):
            parse_pcapng(struct.pack("<II", 1, 13) + b"\x00" * 5)  # unaligned!


if __name__ == "__main__":
    unittest.main()
