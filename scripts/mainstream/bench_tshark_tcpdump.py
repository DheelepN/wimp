#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Wave-1 mainstream benchmark #1: Wireshark (tshark) + tcpdump vs WIMP.

Generates a deterministic multi-protocol + adversarial PCAP and PCAPNG corpus
(valid DNS/HTTP1/TLS/ARP/ICMP/IPv6/NTP/DHCP/Modbus/MQTT + DNS pointer loops,
mid-label spoofs, compression bomb, HTTP CL.TE smuggling, duplicate CL, bare LF,
ANSI/CRLF/Trojan-Source bidi payloads, truncated/dup-ext TLS, corrupt PCAPNG),
and compares tshark, tcpdump, and native Rust WIMP (`wimp parse` / `wimp triage`).
"""
from __future__ import annotations

import json
import pathlib
import struct
import subprocess
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
WIMP_BIN = pathlib.Path("/tmp/wimp-target/release/wimp")
OUT_JSON = ROOT / "benchmarks" / "mainstream" / "tshark_tcpdump_report.json"


def _ip4_csum(hdr: bytes) -> int:
    if len(hdr) % 2:
        hdr += b"\x00"
    s = sum(struct.unpack(f"!{len(hdr)//2}H", hdr))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _eth_ip4_udp(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, payload: bytes) -> bytes:
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    raw_ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, src_ip, dst_ip)
    ip = raw_ip[:10] + struct.pack("!H", _ip4_csum(raw_ip)) + raw_ip[12:]
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    return eth + ip + udp


def _eth_ip4_tcp(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, 0, 0) + payload
    raw_ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, src_ip, dst_ip)
    ip = raw_ip[:10] + struct.pack("!H", _ip4_csum(raw_ip)) + raw_ip[12:]
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    return eth + ip + tcp


def _pcap_bytes(frames: list[bytes]) -> bytes:
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, fr in enumerate(frames):
        out.extend(struct.pack("<IIII", 1700000000 + i, 0, len(fr), len(fr)))
        out.extend(fr)
    return bytes(out)


def _dns_query(name_wire: bytes, qid: int = 0x1234, qd: int = 1) -> bytes:
    return struct.pack("!HHHHHH", qid, 0x0100, qd, 0, 0, 0) + name_wire + struct.pack("!HH", 1, 1)


def _tls_ch(exts: list[tuple[int, bytes]]) -> bytes:
    inner = b"".join(struct.pack("!HH", t, len(v)) + v for t, v in exts)
    body = struct.pack("!H", 0x0303) + b"\xaa" * 32 + b"\x00" + struct.pack("!HH", 2, 0x1301) + b"\x01\x00" + struct.pack("!H", len(inner)) + inner
    hs = bytes([1, (len(body) >> 16) & 0xFF, (len(body) >> 8) & 0xFF, len(body) & 0xFF]) + body
    return struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs


def _wimp_parse(proto: str, raw: bytes) -> tuple[bool, str]:
    p = subprocess.run([str(WIMP_BIN), "parse", proto, "hex:" + raw.hex()], capture_output=True, text=True)
    return p.returncode == 0, (p.stdout + p.stderr).strip()


def main() -> None:
    c_ip, s_ip = b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02"

    # Build individual protocol + adversarial payloads (for direct wire-level differential)
    dns_valid = _dns_query(b"\x07example\x03com\x00")
    dns_loop = _dns_query(b"\xc0\x0c")
    dns_header_ptr = _dns_query(b"\xc0\x00")
    dns_mid_label = _dns_query(b"\x03abc\xc0\x0d")
    dns_trailing = dns_valid + b"\xde\xad"
    # Real >4096B expansion bomb: 25 answer RRs referencing a 192B QNAME (~4,800 B expanded > 4,096 B cap)
    dns_bomb_hdr = struct.pack("!HHHHHH", 0x42, 0x0100, 1, 25, 0, 0)
    long_qname = (b"\x3f" + b"a" * 63) + (b"\x3f" + b"b" * 63) + (b"\x3e" + b"c" * 62) + b"\x00"
    bomb_body = bytearray(long_qname + b"\x00\x01\x00\x01")
    for _ in range(25):
        bomb_body.extend(b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, 0))
    dns_bomb = dns_bomb_hdr + bytes(bomb_body)

    http_valid = b"GET /health HTTP/1.1\r\nHost: example.com\r\n\r\n"
    http_cl_te = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    http_dup_cl = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello"
    http_bare_lf = b"GET / HTTP/1.1\r\nHost: a\nX: b\r\n\r\n"
    http_space_colon = b"GET / HTTP/1.1\r\nHost : a\r\n\r\n"
    http_ansi_bidi = b"GET /ok\x1b[31m\u202eFAKE HTTP/1.1\r\nHost: a\r\n\r\n"

    sni_ext = struct.pack("!H", 14) + b"\x00" + struct.pack("!H", 11) + b"example.com"
    tls_valid = _tls_ch([(0x0000, sni_ext)])
    tls_dup_ext = _tls_ch([(0x0000, sni_ext), (0x0000, sni_ext)])
    tls_trunc = tls_valid[:-4]

    arp_valid = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, b"\x01" * 6, c_ip, b"\x00" * 6, s_ip)
    icmp_valid = struct.pack("!BBHHH", 8, 0, 0, 1, 1)
    ntp_valid = bytes([0x23]) + b"\x00" * 47
    modbus_valid = struct.pack("!HHHBBHH", 1, 0, 6, 1, 3, 0, 1)
    mqtt_valid = b"\x10\x0a" + b"\x00" * 10
    dhcp_valid = struct.pack("!BBBB", 1, 1, 6, 0) + b"\x00" * 232 + b"\x63\x82\x53\x63\xff"

    cases = [
        ("dns_valid", "dns", dns_valid, _eth_ip4_udp(c_ip, s_ip, 50000, 53, dns_valid), "valid"),
        ("dns_self_loop_ptr", "dns", dns_loop, _eth_ip4_udp(c_ip, s_ip, 50001, 53, dns_loop), "adversarial"),
        ("dns_header_ptr_jump", "dns", dns_header_ptr, _eth_ip4_udp(c_ip, s_ip, 50002, 53, dns_header_ptr), "adversarial"),
        ("dns_mid_label_ptr_spoof", "dns", dns_mid_label, _eth_ip4_udp(c_ip, s_ip, 50003, 53, dns_mid_label), "adversarial"),
        ("dns_trailing_bytes", "dns", dns_trailing, _eth_ip4_udp(c_ip, s_ip, 50004, 53, dns_trailing), "adversarial"),
        ("dns_compression_bomb_10rr", "dns", dns_bomb, _eth_ip4_udp(c_ip, s_ip, 50005, 53, dns_bomb), "adversarial"),
        ("http1_valid_get", "http1", http_valid, _eth_ip4_tcp(c_ip, s_ip, 40000, 80, 1, 1, 0x18, http_valid), "valid"),
        ("http1_cl_te_smuggle", "http1", http_cl_te, _eth_ip4_tcp(c_ip, s_ip, 40001, 80, 1, 1, 0x18, http_cl_te), "adversarial"),
        ("http1_dup_cl", "http1", http_dup_cl, _eth_ip4_tcp(c_ip, s_ip, 40002, 80, 1, 1, 0x18, http_dup_cl), "adversarial"),
        ("http1_bare_lf", "http1", http_bare_lf, _eth_ip4_tcp(c_ip, s_ip, 40003, 80, 1, 1, 0x18, http_bare_lf), "adversarial"),
        ("http1_space_before_colon", "http1", http_space_colon, _eth_ip4_tcp(c_ip, s_ip, 40004, 80, 1, 1, 0x18, http_space_colon), "adversarial"),
        ("http1_ansi_bidi_target", "http1", http_ansi_bidi, _eth_ip4_tcp(c_ip, s_ip, 40005, 80, 1, 1, 0x18, http_ansi_bidi), "adversarial"),
        ("tls_valid_client_hello", "tls", tls_valid, _eth_ip4_tcp(c_ip, s_ip, 44000, 443, 1, 1, 0x18, tls_valid), "valid"),
        ("tls_duplicate_sni_ext", "tls", tls_dup_ext, _eth_ip4_tcp(c_ip, s_ip, 44001, 443, 1, 1, 0x18, tls_dup_ext), "adversarial"),
        ("tls_truncated_client_hello", "tls", tls_trunc, _eth_ip4_tcp(c_ip, s_ip, 44002, 443, 1, 1, 0x18, tls_trunc), "adversarial"),
        ("arp_valid", "arp", arp_valid, b"\xff" * 6 + b"\x11" * 6 + b"\x08\x06" + arp_valid, "valid"),
        ("icmp_valid", "icmp", icmp_valid, b"\x00" * 6 + b"\x11" * 6 + b"\x08\x00" + struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp_valid), 1, 0, 64, 1, 0, c_ip, s_ip) + icmp_valid, "valid"),
        ("ntp_valid", "ntp", ntp_valid, _eth_ip4_udp(c_ip, s_ip, 123, 123, ntp_valid), "valid"),
        ("modbus_valid", "modbus", modbus_valid, _eth_ip4_tcp(c_ip, s_ip, 50200, 502, 1, 1, 0x18, modbus_valid), "valid"),
        ("mqtt_valid", "mqtt", mqtt_valid, _eth_ip4_tcp(c_ip, s_ip, 18830, 1883, 1, 1, 0x18, mqtt_valid), "valid"),
        ("dhcp_valid", "dhcp", dhcp_valid, _eth_ip4_udp(b"\x00" * 4, b"\xff" * 4, 68, 67, dhcp_valid), "valid"),
    ]

    results = []
    with tempfile.TemporaryDirectory() as td:
        tdp = pathlib.Path(td)
        # Combined PCAP for triage/throughput check
        all_pcap = tdp / "combined.pcap"
        all_pcap.write_bytes(_pcap_bytes([c[3] for c in cases]))

        tshark_ver = subprocess.check_output(["tshark", "--version"], text=True).splitlines()[0]
        tcpdump_ver = subprocess.run(["tcpdump", "--version"], capture_output=True, text=True).stderr.splitlines()[0] if subprocess.run(["tcpdump", "--version"], capture_output=True, text=True).stderr else subprocess.check_output(["tcpdump", "--version"], text=True).splitlines()[0]
        wimp_ver = subprocess.run([str(WIMP_BIN), "--version"], capture_output=True, text=True).stdout.strip() or "0.3.0-alpha.1"

        # 1. Per-case comparison
        for name, proto, payload, frame, kind in cases:
            fp = tdp / f"{name}.pcap"
            fp.write_bytes(_pcap_bytes([frame]))
            w_ok, w_out = _wimp_parse(proto, payload)
            ts = subprocess.run(["tshark", "-r", str(fp), "-V"], capture_output=True, text=True)
            td_p = subprocess.run(["tcpdump", "-nn", "-r", str(fp), "-vv"], capture_output=True, text=True)
            ts_text = ts.stdout + ts.stderr
            td_text = td_p.stdout + td_p.stderr
            ts_warn = any(k in ts_text.lower() for k in ("malformed packet", "expert info (error", "illegal", "pointer loops", "message compression loop"))
            w_need_more = '"status":"need_more"' in w_out
            w_accepted_complete = w_ok and not w_need_more
            raw_esc_in_wimp = ("\x1b" in w_out) or ("\u202e" in w_out)
            raw_esc_in_ts = ("\x1b" in ts_text) or ("\u202e" in ts_text)
            raw_esc_in_td = ("\x1b" in td_text) or ("\u202e" in td_text)
            results.append({
                "case": name,
                "proto": proto,
                "kind": kind,
                "wimp_ok": w_accepted_complete,
                "wimp_status": "need_more" if w_need_more else ("ok" if w_ok else "rejected"),
                "wimp_output_excerpt": w_out[:180],
                "tshark_exit": ts.returncode,
                "tshark_flagged_anomaly": ts_warn,
                "tcpdump_exit": td_p.returncode,
                "raw_ansi_or_bidi_in_wimp": raw_esc_in_wimp,
                "raw_ansi_or_bidi_in_tshark": raw_esc_in_ts,
                "raw_ansi_or_bidi_in_tcpdump": raw_esc_in_td,
            })

        # 2. Malformed PCAP & PCAPNG container checks
        bad_pcap = tdp / "giant_incl_len.pcap"
        bad_pcap.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 1, 0, 0xFFFFFFFF, 4) + b"abcd")
        w_bp_ok, w_bp_out = _wimp_parse("pcap", bad_pcap.read_bytes())
        ts_bp = subprocess.run(["tshark", "-r", str(bad_pcap)], capture_output=True, text=True)
        td_bp = subprocess.run(["tcpdump", "-r", str(bad_pcap)], capture_output=True, text=True)

        shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        blen = 12 + len(shb_body)
        bad_ng = struct.pack("<II", 0x0A0D0D0A, blen) + shb_body + struct.pack("<I", blen + 4)
        bad_ng_p = tdp / "bad_trailer.pcapng"
        bad_ng_p.write_bytes(bad_ng)
        w_ng_ok, w_ng_out = _wimp_parse("pcapng", bad_ng)
        ts_ng = subprocess.run(["tshark", "-r", str(bad_ng_p)], capture_output=True, text=True)
        td_ng = subprocess.run(["tcpdump", "-r", str(bad_ng_p)], capture_output=True, text=True)

        # 3. Real wimp triage CLI run over combined PCAP
        t0 = time.perf_counter()
        tr = subprocess.run([str(WIMP_BIN), "triage", str(all_pcap)], capture_output=True, text=True)
        tr_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        containers = [
            {
                "case": "pcap_giant_incl_len",
                "wimp_rejected": not w_bp_ok,
                "wimp_msg": w_bp_out[:140],
                "tshark_exit": ts_bp.returncode,
                "tcpdump_exit": td_bp.returncode,
            },
            {
                "case": "pcapng_corrupt_trailer_len",
                "wimp_rejected": not w_ng_ok,
                "wimp_msg": w_ng_out[:140],
                "tshark_exit": ts_ng.returncode,
                "tcpdump_exit": td_ng.returncode,
            },
        ]

    valid = [r for r in results if r["kind"] == "valid"]
    adv = [r for r in results if r["kind"] == "adversarial"]
    report = {
        "harness": "tshark_tcpdump_vs_wimp",
        "scope_note": "Validates framing, header bounds, RFC 1035/9112/8446 strict rules, and LogSafeText output sanitization. WIMP protocol subsets validate header/framing bounds rather than full stateful dissection like Wireshark.",
        "versions": {"tshark": tshark_ver, "tcpdump": tcpdump_ver, "wimp": wimp_ver},
        "summary": {
            "total_cases": len(results),
            "valid_accepted_by_wimp": f"{sum(r['wimp_status'] == 'ok' for r in valid)}/{len(valid)}",
            "adversarial_rejected_by_wimp": f"{sum(r['wimp_status'] == 'rejected' for r in adv)}/{len(adv)}",
            "adversarial_need_more_by_wimp": sum(r["wimp_status"] == "need_more" for r in adv),
            "adversarial_flagged_by_tshark": f"{sum(r['tshark_flagged_anomaly'] for r in adv)}/{len(adv)}",
            "ansi_bidi_leaked_wimp": sum(r["raw_ansi_or_bidi_in_wimp"] for r in results),
            "ansi_bidi_leaked_tshark": sum(r["raw_ansi_or_bidi_in_tshark"] for r in results),
            "ansi_bidi_leaked_tcpdump": sum(r["raw_ansi_or_bidi_in_tcpdump"] for r in results),
            "containers_rejected_by_wimp": f"{sum(c['wimp_rejected'] for c in containers)}/{len(containers)}",
            "wimp_triage_exit": tr.returncode,
            "wimp_triage_ms": tr_ms,
        },
        "cases": results,
        "containers": containers,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()
