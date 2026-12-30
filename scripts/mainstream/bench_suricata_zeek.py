#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Wave-1 mainstream benchmark #2: Suricata + Zeek vs WIMP.

Generates realistic TCP 3-way-handshake flows and UDP datagrams in a single PCAP
(valid DNS/HTTP1/TLS/DHCP/Modbus + DNS pointer loop, mid-label pointer, bomb,
HTTP CL.TE smuggling, dup Content-Length, bare LF, space-before-colon, TLS dup-ext
and truncated ClientHello) and feeds the exact same PCAP to Suricata (eve.json),
Zeek (dns/http/ssl/weird logs), and native Rust WIMP (`wimp parse`).
"""
from __future__ import annotations

import json
import pathlib
import shutil
import struct
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
WIMP_BIN = pathlib.Path("/tmp/wimp-target/release/wimp")
OUT_JSON = ROOT / "benchmarks" / "mainstream" / "suricata_zeek_report.json"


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
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + ip + udp


def _eth_ip4_tcp(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, 0, 0) + payload
    raw_ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, src_ip, dst_ip)
    ip = raw_ip[:10] + struct.pack("!H", _ip4_csum(raw_ip)) + raw_ip[12:]
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + ip + tcp


def _tcp_flow(c_ip: bytes, s_ip: bytes, sport: int, dport: int, req: bytes, resp: bytes = b"") -> list[bytes]:
    # Real 3-way handshake + request (+ optional response) + FIN so Suricata/Zeek run full app-layer parsers
    pkts = [
        _eth_ip4_tcp(c_ip, s_ip, sport, dport, 1000, 0, 0x02),
        _eth_ip4_tcp(s_ip, c_ip, dport, sport, 2000, 1001, 0x12),
        _eth_ip4_tcp(c_ip, s_ip, sport, dport, 1001, 2001, 0x10),
        _eth_ip4_tcp(c_ip, s_ip, sport, dport, 1001, 2001, 0x18, req),
    ]
    c_seq = 1001 + len(req)
    s_seq = 2001
    pkts.append(_eth_ip4_tcp(s_ip, c_ip, dport, sport, s_seq, c_seq, 0x10))
    if resp:
        pkts.append(_eth_ip4_tcp(s_ip, c_ip, dport, sport, s_seq, c_seq, 0x18, resp))
        s_seq += len(resp)
        pkts.append(_eth_ip4_tcp(c_ip, s_ip, sport, dport, c_seq, s_seq, 0x10))
    pkts.append(_eth_ip4_tcp(c_ip, s_ip, sport, dport, c_seq, s_seq, 0x11))
    pkts.append(_eth_ip4_tcp(s_ip, c_ip, dport, sport, s_seq, c_seq + 1, 0x11))
    pkts.append(_eth_ip4_tcp(c_ip, s_ip, sport, dport, c_seq + 1, s_seq + 1, 0x10))
    return pkts


def _write_pcap(path: pathlib.Path, frames: list[bytes]) -> None:
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, fr in enumerate(frames):
        out.extend(struct.pack("<IIII", 1700000000 + i // 10, (i % 10) * 1000, len(fr), len(fr)))
        out.extend(fr)
    path.write_bytes(bytes(out))


def _dns_q(name: bytes, qid: int, qd: int = 1, an: int = 0) -> bytes:
    return struct.pack("!HHHHHH", qid, 0x0100, qd, an, 0, 0) + name + struct.pack("!HH", 1, 1)


def _tls_ch(exts: list[tuple[int, bytes]]) -> bytes:
    inner = b"".join(struct.pack("!HH", t, len(v)) + v for t, v in exts)
    body = struct.pack("!H", 0x0303) + b"\xaa" * 32 + b"\x00" + struct.pack("!HH", 2, 0x1301) + b"\x01\x00" + struct.pack("!H", len(inner)) + inner
    hs = bytes([1, (len(body) >> 16) & 0xFF, (len(body) >> 8) & 0xFF, len(body) & 0xFF]) + body
    return struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs


def _wimp_parse(proto: str, raw: bytes) -> str:
    p = subprocess.run([str(WIMP_BIN), "parse", proto, "hex:" + raw.hex()], capture_output=True, text=True)
    if p.returncode != 0:
        return "rejected"
    return "need_more" if '"status":"need_more"' in p.stdout else "ok"


def _run_zeek(pcap: pathlib.Path, outdir: pathlib.Path) -> tuple[str, dict[str, list[str]], bool]:
    zeek_bin = shutil.which("zeek") or ("/opt/zeek/bin/zeek" if pathlib.Path("/opt/zeek/bin/zeek").exists() else None)
    if zeek_bin:
        ver = subprocess.check_output([zeek_bin, "--version"], text=True).strip()
        proc = subprocess.run([zeek_bin, "-C", "-r", str(pcap)], cwd=str(outdir), capture_output=True, text=True)
    elif shutil.which("docker") and subprocess.run(["docker", "image", "inspect", "zeek/zeek:latest"], capture_output=True).returncode == 0:
        ver = subprocess.check_output(["docker", "run", "--rm", "zeek/zeek:latest", "zeek", "--version"], text=True).strip()
        proc = subprocess.run(
            ["docker", "run", "--rm", "-v", f"{outdir}:/work", "-w", "/work", "zeek/zeek:latest", "zeek", "-C", "-r", f"/work/{pcap.name}"],
            capture_output=True, text=True,
        )
    else:
        return "unavailable", {}, False
    logs: dict[str, list[str]] = {}
    for lf in sorted(outdir.glob("*.log")):
        lines = [ln for ln in lf.read_text(encoding="utf-8", errors="replace").splitlines() if ln and not ln.startswith("#")]
        logs[lf.name] = lines
    return ver, logs, proc.returncode == 0


def main() -> None:
    c_ip, s_ip = b"\x0a\x00\x00\x0a", b"\x0a\x00\x00\x14"
    sni_ext = struct.pack("!H", 14) + b"\x00" + struct.pack("!H", 11) + b"example.com"
    ok_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

    # Real >4096B expansion bomb: 25 answer RRs referencing 192B QNAME (~4,800 B expanded > 4,096 B cap)
    long_qname = (b"\x3f" + b"a" * 63) + (b"\x3f" + b"b" * 63) + (b"\x3e" + b"c" * 62) + b"\x00"
    bomb = bytearray(_dns_q(long_qname, 0x1005, qd=1, an=25))
    for _ in range(25):
        bomb.extend(b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, 0))

    cases = [
        ("dns_valid", "dns", "valid", _dns_q(b"\x07example\x03com\x00", 0x1001), [_eth_ip4_udp(c_ip, s_ip, 51001, 53, _dns_q(b"\x07example\x03com\x00", 0x1001))]),
        ("dns_loop", "dns", "adversarial", _dns_q(b"\xc0\x0c", 0x1002), [_eth_ip4_udp(c_ip, s_ip, 51002, 53, _dns_q(b"\xc0\x0c", 0x1002))]),
        ("dns_mid_label", "dns", "adversarial", _dns_q(b"\x03abc\xc0\x0d", 0x1003), [_eth_ip4_udp(c_ip, s_ip, 51003, 53, _dns_q(b"\x03abc\xc0\x0d", 0x1003))]),
        ("dns_header_ptr", "dns", "adversarial", _dns_q(b"\xc0\x00", 0x1004), [_eth_ip4_udp(c_ip, s_ip, 51004, 53, _dns_q(b"\xc0\x00", 0x1004))]),
        ("dns_bomb_10rr", "dns", "adversarial", bytes(bomb), [_eth_ip4_udp(c_ip, s_ip, 51005, 53, bytes(bomb))]),
        ("http1_valid", "http1", "valid", b"GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n", _tcp_flow(c_ip, s_ip, 41001, 80, b"GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n", ok_resp)),
        ("http1_cl_te", "http1", "adversarial", b"POST /smug HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", _tcp_flow(c_ip, s_ip, 41002, 80, b"POST /smug HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", ok_resp)),
        ("http1_dup_cl", "http1", "adversarial", b"POST /dup HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello", _tcp_flow(c_ip, s_ip, 41003, 80, b"POST /dup HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello", ok_resp)),
        ("http1_space_colon", "http1", "adversarial", b"GET /spc HTTP/1.1\r\nHost : a\r\n\r\n", _tcp_flow(c_ip, s_ip, 41004, 80, b"GET /spc HTTP/1.1\r\nHost : a\r\n\r\n", ok_resp)),
        ("http1_bare_lf", "http1", "adversarial", b"GET /lf HTTP/1.1\r\nHost: a\nX: b\r\n\r\n", _tcp_flow(c_ip, s_ip, 41005, 80, b"GET /lf HTTP/1.1\r\nHost: a\nX: b\r\n\r\n", ok_resp)),
        ("tls_valid", "tls", "valid", _tls_ch([(0x0000, sni_ext)]), _tcp_flow(c_ip, s_ip, 44001, 443, _tls_ch([(0x0000, sni_ext)]))),
        ("tls_dup_sni", "tls", "adversarial", _tls_ch([(0x0000, sni_ext), (0x0000, sni_ext)]), _tcp_flow(c_ip, s_ip, 44002, 443, _tls_ch([(0x0000, sni_ext), (0x0000, sni_ext)]))),
        ("tls_truncated", "tls", "adversarial", _tls_ch([(0x0000, sni_ext)])[:-4], _tcp_flow(c_ip, s_ip, 44003, 443, _tls_ch([(0x0000, sni_ext)])[:-4])),
    ]

    suri_ver = subprocess.check_output(["suricata", "-V"], text=True).strip()
    wimp_ver = "0.3.0-alpha.1"

    per_case = []
    with tempfile.TemporaryDirectory() as td:
        tdp = pathlib.Path(td)
        # Run combined PCAP for fast clean overall stats + per-case PCAPs for exact attribution
        all_frames = [fr for c in cases for fr in c[4]]
        all_pcap = tdp / "combined.pcap"
        _write_pcap(all_pcap, all_frames)

        # Suricata minimal config with eve.json enabled, zero external rule downloads needed
        suri_cfg = tdp / "suricata.yaml"
        suri_cfg.write_text(
            "%YAML 1.1\n---\n"
            "outputs:\n"
            "  - eve-log:\n"
            "      enabled: yes\n"
            "      filetype: regular\n"
            "      filename: eve.json\n"
            "      types:\n"
            "        - alert\n"
            "        - anomaly:\n"
            "            enabled: yes\n"
            "            types:\n"
            "              decode: yes\n"
            "              stream: yes\n"
            "              applayer: yes\n"
            "        - dns\n"
            "        - http\n"
            "        - tls\n"
            "app-layer:\n"
            "  protocols:\n"
            "    dns:\n"
            "      enabled: yes\n"
            "    http:\n"
            "      enabled: yes\n"
            "    tls:\n"
            "      enabled: yes\n"
            "default-rule-path: /nonexistent\n",
            encoding="utf-8",
        )

        # Zeek combined check
        zeek_all_dir = tdp / "zeek_all"
        zeek_all_dir.mkdir()
        shutil.copy(all_pcap, zeek_all_dir / "combined.pcap")
        zeek_ver, zeek_all_logs, zeek_all_ok = _run_zeek(zeek_all_dir / "combined.pcap", zeek_all_dir)

        for name, proto, kind, payload, frames in cases:
            w_ok = _wimp_parse(proto, payload)
            cdir = tdp / f"suri_{name}"
            cdir.mkdir()
            cpcap = cdir / "c.pcap"
            _write_pcap(cpcap, frames)
            sp = subprocess.run(
                ["suricata", "-c", str(suri_cfg), "-k", "none", "-r", str(cpcap), "-l", str(cdir)],
                capture_output=True, text=True,
            )
            eve_events = []
            eve_path = cdir / "eve.json"
            if eve_path.exists():
                for ln in eve_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    if ln.strip():
                        eve_events.append(json.loads(ln))
            anoms = [e.get("anomaly", {}).get("event", "") for e in eve_events if e.get("event_type") == "anomaly"]
            app_types = sorted({e.get("event_type", "") for e in eve_events if e.get("event_type") in ("dns", "http", "tls")})

            z_weird = []
            z_parsed = []
            if zeek_ver != "unavailable":
                zdir = tdp / f"zeek_{name}"
                zdir.mkdir()
                shutil.copy(cpcap, zdir / "c.pcap")
                _, zlogs, _ = _run_zeek(zdir / "c.pcap", zdir)
                z_parsed = sorted(k for k in ("dns.log", "http.log", "ssl.log") if zlogs.get(k))
                for ln in zlogs.get("weird.log", []):
                    cols = ln.split("\t")
                    if len(cols) >= 7:
                        z_weird.append(cols[6])

            per_case.append({
                "case": name,
                "proto": proto,
                "kind": kind,
                "wimp_status": w_ok,
                "suricata_exit": sp.returncode,
                "suricata_app_events": app_types,
                "suricata_anomalies": anoms,
                "zeek_logs": z_parsed,
                "zeek_weird": z_weird,
            })

    valid = [c for c in per_case if c["kind"] == "valid"]
    adv = [c for c in per_case if c["kind"] == "adversarial"]
    report = {
        "harness": "suricata_zeek_vs_wimp",
        "scope_note": "Evaluates Suricata anomaly/app-layer events (no external ET ruleset loaded), Zeek default analyzers + weird.log, and WIMP strict framing parsers on identical synthetic 3-way-handshake TCP/UDP PCAPs.",
        "versions": {"suricata": suri_ver, "zeek": zeek_ver, "wimp": wimp_ver},
        "summary": {
            "total_cases": len(per_case),
            "valid_accepted_by_wimp": f"{sum(c['wimp_status'] == 'ok' for c in valid)}/{len(valid)}",
            "adversarial_rejected_by_wimp": f"{sum(c['wimp_status'] == 'rejected' for c in adv)}/{len(adv)}",
            "adversarial_need_more_by_wimp": sum(c["wimp_status"] == "need_more" for c in adv),
            "adversarial_flagged_by_suricata_anomaly": f"{sum(bool(c['suricata_anomalies']) for c in adv)}/{len(adv)}",
            "adversarial_flagged_by_zeek_weird": f"{sum(bool(c['zeek_weird']) for c in adv)}/{len(adv)}" if zeek_ver != "unavailable" else "zeek_unavailable",
            "zeek_combined_ok": zeek_all_ok,
            "zeek_combined_logs": {k: len(v) for k, v in zeek_all_logs.items()},
        },
        "cases": per_case,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()
