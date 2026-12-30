# SPDX-License-Identifier: MIT OR Apache-2.0
"""18 explicit CVE-class replay tests verifying clean rejection or compile-time blocking."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from wimp.runtime import (
    ConfinedPath,
    CsvSafeCell,
    DnsMessage,
    Hostname,
    Http1Request,
    LinearRegex,
    LogSafeText,
    SecError,
    parse_pcap,
)
from wimp.typecheck import check_source


def _dns_pkt(qname: bytes) -> bytes:
    return bytes([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]) + qname + bytes([0x00, 0x01, 0x00, 0x01])


class CveClassReplayTests(unittest.TestCase):
    def test_01_dns_self_loop_pointer(self) -> None:
        with self.assertRaises(SecError):
            DnsMessage.parse(_dns_pkt(bytes([0xC0, 0x0C])), expand_budget=4096)

    def test_02_dns_mid_label_pointer_spoof(self) -> None:
        # First label starts at 12 (`03 abc`), second label jumps into middle at 13 (`0xC0 0x0D`)
        with self.assertRaises(SecError):
            DnsMessage.parse(_dns_pkt(bytes([3]) + b"abc" + bytes([0xC0, 0x0D])), expand_budget=4096)

    def test_03_dns_header_pointer_jump(self) -> None:
        with self.assertRaises(SecError):
            DnsMessage.parse(_dns_pkt(bytes([0xC0, 0x00])), expand_budget=4096)

    def test_04_dns_compression_bomb_budget(self) -> None:
        # Build chain of overlapping pointers expanding beyond expand_budget=128
        parts = bytearray(bytes([0x12, 0x34, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]))
        parts.extend(bytes([60]) + b"a" * 60 + bytes([0]))
        parts.extend(bytes([0x00, 0x01, 0x00, 0x01]))
        parts.extend(bytes([0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]))
        with self.assertRaises(SecError):
            DnsMessage.parse(bytes(parts), expand_budget=80)

    def test_05_dig_option_injection_concat_f(self) -> None:
        for hostile in ("-f/etc/passwd", "-tANY", "@127.0.0.1", "+short"):
            with self.assertRaises(SecError):
                Hostname.parse(hostile)

    def test_06_http_cl_te_smuggling(self) -> None:
        raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        with self.assertRaises(SecError):
            Http1Request.parse(raw)

    def test_07_http_duplicate_content_length(self) -> None:
        raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nabcd"
        with self.assertRaises(SecError):
            Http1Request.parse(raw)

    def test_08_http_obs_fold_header(self) -> None:
        raw = b"GET / HTTP/1.1\r\nHost: a\r\nX-Test: 1\r\n folded\r\n\r\n"
        with self.assertRaises(SecError):
            Http1Request.parse(raw)

    def test_09_http_ctl_in_header(self) -> None:
        raw = b"GET / HTTP/1.1\r\nHost: a\x07b\r\n\r\n"
        with self.assertRaises(SecError):
            Http1Request.parse(raw)

    def test_10_http_non_ascii_request_line(self) -> None:
        raw = b"GET /\xba HTTP/1.1\r\nHost: a\r\n\r\n"
        with self.assertRaises(SecError):
            Http1Request.parse(raw)

    def test_11_http_unicode_superscript_content_length(self) -> None:
        raw = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: \u00b3\r\n\r\n".encode("latin-1")
        with self.assertRaises(SecError):
            Http1Request.parse(raw)

    def test_12_pcap_giant_incl_len_bomb(self) -> None:
        hdr = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
        rec = bytes.fromhex("0000000000000000ffffffffffffffff")
        with self.assertRaises(SecError):
            parse_pcap(hdr + rec)

    def test_13_redos_catastrophic_backtracking(self) -> None:
        rx = LinearRegex("(a+)+")
        self.assertFalse(rx.fullmatch("a" * 500 + "!"))

    def test_14_path_traversal_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(SecError):
                ConfinedPath.parse("../../etc/passwd").open_beneath(td)

    def test_15_log_ansi_crlf_and_bidi_neutralized(self) -> None:
        cleaned = LogSafeText.sanitize("ok\x1b[31m\r\n\u202eevil").value
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\r", cleaned)
        self.assertNotIn("\n", cleaned)
        self.assertNotIn("\u202e", cleaned)

    def test_16_csv_formula_and_leading_space_tab_bypass(self) -> None:
        for payload in ("=CMD|' /C calc'!A0", " \t=1+1", "+1+1", "@SUM(1,2)"):
            out = CsvSafeCell.sanitize(payload).value
            self.assertTrue(out.startswith("'"), f"expected neutralized quote for {payload!r}, got {out!r}")

    def test_17_secret_leak_to_print_and_derive_blocked(self) -> None:
        r1 = check_source('guard f() { let k: !bytes = env.secret("K")\nsink print k }', "t.wsec")
        self.assertTrue(any(d.code == "SEC010" for d in r1.diagnostics))
        r2 = check_source("@derive(Debug)\nstruct S { k: !bytes }", "t.wsec")
        self.assertTrue(any(d.code == "SEC018" for d in r2.diagnostics))

    def test_18_shell_exec_and_unjustified_reveal_blocked(self) -> None:
        r1 = check_source('guard f() { sink exec "/bin/sh" ["-c", "id"] }', "t.wsec")
        self.assertTrue(any(d.code == "SEC003" for d in r1.diagnostics))
        r2 = check_source('guard f() { let k: !bytes = env.secret("K")\nunseal k because "" }', "t.wsec")
        self.assertTrue(any(d.code == "SEC019" for d in r2.diagnostics))


if __name__ == "__main__":
    unittest.main()
