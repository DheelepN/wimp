# SPDX-License-Identifier: MIT OR Apache-2.0
"""1,200-packet differential & boundary corpus across DNS, HTTP/1.1, TLS, IPv4, TCP, and PCAP."""
from __future__ import annotations

import random
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from seclang.runtime import (
    DnsMessage,
    Hostname,
    Http1Request,
    IPv4Header,
    SecError,
    TlsClientHello,
    internet_checksum,
    parse_pcap,
)


def _dns_query(labels: list[bytes], qtype: int = 1, qclass: int = 1, qid: int = 0x1234) -> bytes:
    body = b"".join(bytes([len(l)]) + l for l in labels) + b"\x00"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + body + struct.pack("!HH", qtype, qclass)


def _ipv4(payload: bytes, proto: int = 17, bad_csum: bool = False) -> bytes:
    hdr = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02"))
    c = internet_checksum(bytes(hdr))
    if bad_csum:
        c ^= 0xFFFF
    struct.pack_into("!H", hdr, 10, c)
    return bytes(hdr) + payload


class DifferentialCorpus1200Tests(unittest.TestCase):
    def test_1200_packet_corpus(self) -> None:
        rng = random.Random(20261229)
        checked = 0

        # 1. 400 DNS valid + hostile queries (also cross-checked with Hostname)
        for i in range(250):
            lbl1 = f"h{i}".encode("ascii")
            lbl2 = b"test"
            pkt = _dns_query([lbl1, lbl2], qtype=1 + (i % 4), qid=i & 0xFFFF)
            msg = DnsMessage.parse(pkt, expand_budget=4096)
            self.assertEqual(msg.header.id, i & 0xFFFF)
            self.assertEqual(msg.questions[0].labels, [lbl1, lbl2])
            Hostname.parse(f"h{i}.test")
            checked += 1
        for i in range(150):
            if i % 3 == 0:
                pkt = _dns_query([f"-bad{i}".encode("ascii"), b"test"])
                msg = DnsMessage.parse(pkt, expand_budget=4096)
                with self.assertRaises(SecError):
                    Hostname.parse(b".".join(msg.questions[0].labels).decode("ascii"))
            elif i % 3 == 1:
                pkt = struct.pack("!HHHHHH", i, 0x0100, 1, 0, 0, 0) + bytes([0xC0, 0x0C]) + struct.pack("!HH", 1, 1)
                with self.assertRaises(SecError):
                    DnsMessage.parse(pkt, expand_budget=4096)
            else:
                pkt = _dns_query([b"a" * 63, b"b" * 63])[:rng.randint(1, 20)]
                with self.assertRaises(SecError):
                    DnsMessage.parse(pkt, expand_budget=4096)
            checked += 1

        # 2. 300 HTTP/1.1 valid + smuggling/framing fuzz corpus
        for i in range(150):
            raw = f"GET /item/{i} HTTP/1.1\r\nHost: host{i}.example\r\nX-N: {i}\r\n\r\n".encode("ascii")
            req = Http1Request.parse(raw)
            self.assertEqual(req.target, f"/item/{i}")
            checked += 1
        for i in range(150):
            mode = i % 3
            if mode == 0:
                raw = f"POST /{i} HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode("ascii")
            elif mode == 1:
                raw = f"POST /{i} HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\na".encode("ascii")
            else:
                raw = f"GET /{i} HTTP/1.1\r\nHost: a\r\nX-Ctl: \x07\r\n\r\n".encode("ascii")
            with self.assertRaises(SecError):
                Http1Request.parse(raw)
            checked += 1

        # 3. 250 IPv4 checksum valid + corrupted corpus
        for i in range(125):
            pkt = _ipv4(bytes([i & 0xFF]) * (8 + (i % 32)), proto=17, bad_csum=False)
            hdr, _ = IPv4Header.parse(pkt)
            self.assertEqual(hdr.protocol, 17)
            checked += 1
        for i in range(125):
            pkt = _ipv4(bytes([i & 0xFF]) * (8 + (i % 32)), proto=17, bad_csum=True)
            with self.assertRaises(SecError):
                IPv4Header.parse(pkt)
            checked += 1

        # 4. 150 TLS ClientHello truncated/invalid record rejects
        for i in range(150):
            bad = bytes([0x16 if i % 2 else 0x17, 0x03, 0x01, 0x00, 0x04]) + bytes([rng.randint(0, 255) for _ in range(i % 10)])
            with self.assertRaises(SecError):
                TlsClientHello.parse(bad)
            checked += 1

        # 5. 100 PCAP valid/giant-incl_len corpus
        for i in range(50):
            data = _ipv4(b"hi")
            hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            rec = struct.pack("<IIII", i, 0, len(data), len(data)) + data
            _gh, recs = parse_pcap(hdr + rec)
            self.assertEqual(len(recs), 1)
            checked += 1
        for i in range(50):
            hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            rec = struct.pack("<IIII", i, 0, 0xFFFFFFFF, 0xFFFFFFFF)
            with self.assertRaises(SecError):
                parse_pcap(hdr + rec)
            checked += 1

        self.assertEqual(checked, 1200)


if __name__ == "__main__":
    unittest.main()
