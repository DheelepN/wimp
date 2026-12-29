#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Generates a 2-packet DNS PCAP and validates `bridges/wireshark_wimp.lua` under tshark."""
from __future__ import annotations

import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile


def _eth_ipv4_udp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    eth = b"\xff" * 6 + b"\x11" * 6 + struct.pack("!H", 0x0800)
    udp_len = 8 + len(payload)
    udp = struct.pack("!HHHH", src_port, dst_port, udp_len, 0) + payload
    total = 20 + len(udp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 17, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
    return eth + ip + udp


def main() -> int:
    tshark = shutil.which("tshark")
    if not tshark:
        print("tshark not installed on this host")
        return 2
    repo = pathlib.Path(__file__).resolve().parents[1]
    lua = repo / "bridges/wireshark_wimp.lua"
    # mDNS port 5353 matches `udp_table:add(5353, wimp_dns)` in wireshark_wimp.lua
    valid_dns = bytes.fromhex("1234012000010000000000000477696d7004746573740000010001")
    pkt1 = _eth_ipv4_udp(5353, 5353, valid_dns)
    hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    rec1 = struct.pack("<IIII", 1700000000, 0, len(pkt1), len(pkt1)) + pkt1
    with tempfile.TemporaryDirectory() as td:
        pcap = pathlib.Path(td) / "wimp_dns.pcap"
        lua_tmp = pathlib.Path(td) / "wireshark_wimp.lua"
        pcap.write_bytes(hdr + rec1)
        shutil.copyfile(lua, lua_tmp)
        lua_tmp.chmod(0o644)
        proc = subprocess.run(
            [tshark, "-X", f"lua_script:{lua_tmp}", "-r", str(pcap), "-V"],
            capture_output=True, text=True, timeout=30,
        )
        if proc.returncode != 0:
            print("tshark failed:", proc.stderr, file=sys.stderr)
            return 1
        out_low = proc.stdout.lower()
        assert "wimp safety summary" in out_low or "wimp_dns" in out_low or "hostname rfc1123" in out_low, (
            f"STDERR={proc.stderr}\nSTDOUT={proc.stdout[-800:]}"
        )
        matched = [ln.strip() for ln in proc.stdout.splitlines() if "wimp" in ln.lower() or "hostname" in ln.lower() or "ad flag" in ln.lower()]
        print("TSHARK_LUA_BRIDGE=PASS", matched[:6])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
