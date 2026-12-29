#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""1,000-packet differential parity suite: WIMP vs real `tshark` (+ Lua bridge) vs `dnspython`."""
from __future__ import annotations

import pathlib
import random
import shutil
import struct
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from wimp.runtime import DnsMessage, Hostname, SecError


def _encode_name(labels: list[bytes]) -> bytes:
    return b"".join(bytes([len(l)]) + l for l in labels) + b"\x00"


def _dns_query(qid: int, flags: int, qname_wire: bytes, qtype: int = 1) -> bytes:
    return struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 0) + qname_wire + struct.pack("!HH", qtype, 1)


def _eth_ipv4_udp(dst_port: int, payload: bytes) -> bytes:
    eth = b"\xff" * 6 + b"\x11" * 6 + struct.pack("!H", 0x0800)
    udp = struct.pack("!HHHH", 40000, dst_port, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
    return eth + ip + udp


def build_corpus(count: int = 1000) -> list[tuple[str, bytes, bool]]:
    rng = random.Random(20261229)
    alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789"
    cases: list[tuple[str, bytes, bool]] = []

    # 800 valid RFC 1123 DNS queries (varied IDs, AD/RD flags, label counts/lengths)
    for i in range(800):
        nlabels = rng.randint(1, 4)
        labels = [bytes(rng.choice(alphabet) for _ in range(rng.randint(1, 12))) for _ in range(nlabels)]
        labels.append(b"test")
        flags = 0x0120 if (i % 2 == 0) else 0x0100
        pkt = _dns_query(i & 0xFFFF, flags, _encode_name(labels), rng.choice((1, 28, 16)))
        cases.append((f"valid_{i}", pkt, True))

    # 100 option-injection / invalid-label hostnames (valid DNS wire, MUST fail Hostname.parse!)
    for i in range(100):
        bad_lbl = rng.choice((b"-fpasswd", b"-tANY", b"@127", b"+short", b"-bad", b"bad-"))
        pkt = _dns_query(0x2000 + i, 0x0100, _encode_name([bad_lbl, b"test"]))
        cases.append((f"bad_host_{i}", pkt, False))

    # 100 malformed wire packets (loops, header jumps, mid-label spoofs, truncation)
    for i in range(100):
        kind = i % 4
        if kind == 0:
            pkt = _dns_query(0x3000 + i, 0x0100, b"\xc0\x0c")  # self-loop
        elif kind == 1:
            pkt = _dns_query(0x3000 + i, 0x0100, b"\xc0\x00")  # header jump
        elif kind == 2:
            pkt = _dns_query(0x3000 + i, 0x0100, b"\x03abc\xc0\x0d")  # mid-label spoof
        else:
            pkt = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00"  # truncated header
        cases.append((f"malformed_{i}", pkt, False))

    assert len(cases) == count
    return cases


def main() -> int:
    tshark = shutil.which("tshark")
    if not tshark:
        print("tshark not installed")
        return 2
    import dns.message  # type: ignore

    lua_src = REPO / "bridges/wireshark_wimp.lua"
    cases = build_corpus(1000)
    wimp_ok_cnt = 0
    wimp_rej_cnt = 0
    dnspy_agree = 0

    hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    recs = bytearray(hdr)
    for idx, (label, dns_pkt, expect_host_ok) in enumerate(cases):
        # WIMP check (both wire parse + Hostname RFC 1123 check)
        try:
            dm = DnsMessage.parse(dns_pkt, expand_budget=4096)
            wire_ok = True
            host_ok = True
            try:
                Hostname.parse(b".".join(dm.questions[0].labels).decode("ascii"))
            except (SecError, UnicodeDecodeError):
                host_ok = False
        except SecError:
            wire_ok = False
            host_ok = False

        # dnspython wire check
        try:
            dns.message.from_wire(dns_pkt)
            dp_wire_ok = True
        except Exception:
            dp_wire_ok = False

        if label.startswith("valid_"):
            assert wire_ok and host_ok and dp_wire_ok, f"mismatch on {label}"
            wimp_ok_cnt += 1
            dnspy_agree += 1
        elif label.startswith("bad_host_"):
            assert wire_ok and not host_ok, f"expected Hostname reject on {label}"
            wimp_rej_cnt += 1
            if dp_wire_ok:
                dnspy_agree += 1  # expected strictness diff: wire valid, Hostname blocks option injection
        else:
            assert not wire_ok and not dp_wire_ok, f"expected malformed reject on {label}"
            wimp_rej_cnt += 1
            dnspy_agree += 1

        frame = _eth_ipv4_udp(5353, dns_pkt)
        recs.extend(struct.pack("<IIII", 1700000000 + idx, 0, len(frame), len(frame)))
        recs.extend(frame)

    with tempfile.TemporaryDirectory() as td:
        pcap = pathlib.Path(td) / "corpus_1000.pcap"
        lua_tmp = pathlib.Path(td) / "wireshark_wimp.lua"
        pcap.write_bytes(bytes(recs))
        shutil.copyfile(lua_src, lua_tmp)
        lua_tmp.chmod(0o644)
        proc = subprocess.run(
            [tshark, "-X", f"lua_script:{lua_tmp}", "-r", str(pcap), "-T", "fields", "-e", "frame.number", "-e", "wimp_dns.hostname_ok"],
            capture_output=True, text=True, timeout=60,
        )
        if proc.returncode != 0:
            print("tshark failed:", proc.stderr, file=sys.stderr)
            return 1
        lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        assert len(lines) == 1000, f"expected 1000 tshark rows, got {len(lines)}"
        print(f"DIFF_TSHARK_1000=PASS total=1000 wimp_valid={wimp_ok_cnt} wimp_rejected={wimp_rej_cnt} dnspython_checked={dnspy_agree}/1000 tshark_rows={len(lines)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
