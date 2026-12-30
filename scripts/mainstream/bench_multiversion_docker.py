#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Multi-version (3-5+ versions per tool) parser-differential matrix via Docker.

Strictly local/loopback (`listen 127.0.0.1:<ephemeral>`, `--rm` containers removed
immediately after each version test). Tests historical + latest releases of:
- Nginx (HTTP/1.1 smuggling matrix)
- HAProxy (HTTP/1.1 smuggling matrix)
- Suricata (DNS/HTTP/TLS adversarial PCAP, eve.json anomalies)
- Zeek (DNS/HTTP/TLS adversarial PCAP, weird.log)
- OpenSSL (ASN.1 DER strictness matrix)
"""
from __future__ import annotations

import http.server
import json
import pathlib
import socket
import struct
import subprocess
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT_JSON = ROOT / "benchmarks" / "mainstream" / "multiversion_matrix.json"

HTTP_CASES = [
    ("valid_get", "valid", b"GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    ("valid_post_cl", "valid", b"POST /p HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"),
    ("valid_chunked", "valid", b"POST /c HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
    ("cl_te_smuggle", "smuggling", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"),
    ("te_cl_smuggle", "smuggling", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\nConnection: close\r\n\r\n0\r\n\r\nX"),
    ("dup_cl_same", "smuggling", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"),
    ("dup_cl_conflict", "smuggling", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello"),
    ("te_obfuscated_xchunked", "smuggling", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: xchunked\r\nConnection: close\r\n\r\n0\r\n\r\n"),
    ("te_space_before_colon", "smuggling", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding : chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"),
    ("te_tab_value", "smuggling", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding:\tchunked\r\nConnection: close\r\n\r\n0\r\n\r\n"),
    ("host_space_before_colon", "smuggling", b"GET / HTTP/1.1\r\nHost : 127.0.0.1\r\nConnection: close\r\n\r\n"),
    ("bare_lf_header", "smuggling", b"GET / HTTP/1.1\r\nHost: 127.0.0.1\nX-Smug: 1\r\nConnection: close\r\n\r\n"),
    ("empty_cl", "smuggling", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length:\r\nConnection: close\r\n\r\n"),
    ("signed_cl_plus5", "smuggling", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: +5\r\nConnection: close\r\n\r\nhello"),
    ("latin1_superscript_cl", "smuggling", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: \xb3\r\nConnection: close\r\n\r\nhello"),
    ("chunk_trailing_smuggled", "smuggling", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\nSMUGGLED"),
]

ASN1_CASES = [
    ("der_valid_int", "valid", bytes.fromhex("02 01 05")),
    ("der_valid_seq", "valid", bytes.fromhex("30 06 02 01 01 02 01 02")),
    ("der_valid_octet_str", "valid", bytes.fromhex("04 04 61 62 63 64")),
    ("ber_indefinite_len_0x80", "adversarial", bytes.fromhex("30 80 02 01 05 00 00")),
    ("der_non_minimal_long_len", "adversarial", bytes.fromhex("02 81 01 05")),
    ("der_truncated_value", "adversarial", bytes.fromhex("04 0a 61 62")),
    ("der_trailing_garbage", "adversarial", bytes.fromhex("02 01 05 ff")),
    ("der_giant_len_overflow", "adversarial", bytes.fromhex("04 84 7f ff ff ff 01")),
    ("der_reserved_len_0xff", "adversarial", bytes.fromhex("02 ff 01")),
]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_port(port: int) -> None:
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} did not open")


def _send_raw(port: int, payload: bytes) -> str:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            s.settimeout(1.5)
            s.sendall(payload)
            chunks = []
            try:
                while True:
                    d = s.recv(4096)
                    if not d:
                        break
                    chunks.append(d)
                    if b"\r\n\r\n" in b"".join(chunks):
                        break
            except socket.timeout:
                pass
            raw = b"".join(chunks)
            if not raw:
                return "CLOSED_EMPTY"
            return raw.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
    except Exception as e:
        return f"ERR:{type(e).__name__}"


class _Echo(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        b = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self) -> None:
        te = self.headers.get("Transfer-Encoding", "").lower()
        if "chunked" in te:
            while True:
                ln = self.rfile.readline().strip()
                if not ln:
                    break
                sz = int(ln.split(b";", 1)[0], 16)
                if sz == 0:
                    self.rfile.readline()
                    break
                self.rfile.read(sz)
                self.rfile.readline()
        else:
            cl = int(self.headers.get("Content-Length", "0"))
            if cl > 0:
                self.rfile.read(cl)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args) -> None:
        pass


def _pull(img: str) -> bool:
    return subprocess.run(["docker", "pull", "-q", img], capture_output=True, text=True).returncode == 0


def _ip4_csum(hdr: bytes) -> int:
    if len(hdr) % 2:
        hdr += b"\x00"
    s = sum(struct.unpack(f"!{len(hdr)//2}H", hdr))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _eth_ip4_udp(sip: bytes, dip: bytes, sp: int, dp: int, pl: bytes) -> bytes:
    udp = struct.pack("!HHHH", sp, dp, 8 + len(pl), 0) + pl
    raw = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, sip, dip)
    ip = raw[:10] + struct.pack("!H", _ip4_csum(raw)) + raw[12:]
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + ip + udp


def _eth_ip4_tcp(sip: bytes, dip: bytes, sp: int, dp: int, seq: int, ack: int, fl: int, pl: bytes = b"") -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 0x50, fl, 65535, 0, 0) + pl
    raw = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, sip, dip)
    ip = raw[:10] + struct.pack("!H", _ip4_csum(raw)) + raw[12:]
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + ip + tcp


def _tcp_flow(cip: bytes, sip: bytes, sp: int, dp: int, req: bytes, resp: bytes = b"") -> list[bytes]:
    pkts = [
        _eth_ip4_tcp(cip, sip, sp, dp, 1000, 0, 0x02),
        _eth_ip4_tcp(sip, cip, dp, sp, 2000, 1001, 0x12),
        _eth_ip4_tcp(cip, sip, sp, dp, 1001, 2001, 0x10),
        _eth_ip4_tcp(cip, sip, sp, dp, 1001, 2001, 0x18, req),
    ]
    cs, ss = 1001 + len(req), 2001
    pkts.append(_eth_ip4_tcp(sip, cip, dp, sp, ss, cs, 0x10))
    if resp:
        pkts.append(_eth_ip4_tcp(sip, cip, dp, sp, ss, cs, 0x18, resp))
        ss += len(resp)
        pkts.append(_eth_ip4_tcp(cip, sip, sp, dp, cs, ss, 0x10))
    pkts.extend([
        _eth_ip4_tcp(cip, sip, sp, dp, cs, ss, 0x11),
        _eth_ip4_tcp(sip, cip, dp, sp, ss, cs + 1, 0x11),
        _eth_ip4_tcp(cip, sip, sp, dp, cs + 1, ss + 1, 0x10),
    ])
    return pkts


def _write_pcap(path: pathlib.Path, frames: list[bytes]) -> None:
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, fr in enumerate(frames):
        out.extend(struct.pack("<IIII", 1700000000 + i // 10, (i % 10) * 1000, len(fr), len(fr)))
        out.extend(fr)
    path.write_bytes(bytes(out))


def _build_ids_pcaps(tdp: pathlib.Path) -> list[tuple[str, str, pathlib.Path]]:
    cip, sip = b"\x0a\x00\x00\x0a", b"\x0a\x00\x00\x14"
    def dq(nm: bytes, qid: int, qd: int = 1, an: int = 0) -> bytes:
        return struct.pack("!HHHHHH", qid, 0x0100, qd, an, 0, 0) + nm + struct.pack("!HH", 1, 1)
    def tch(exts: list[tuple[int, bytes]]) -> bytes:
        inner = b"".join(struct.pack("!HH", t, len(v)) + v for t, v in exts)
        body = struct.pack("!H", 0x0303) + b"\xaa" * 32 + b"\x00" + struct.pack("!HH", 2, 0x1301) + b"\x01\x00" + struct.pack("!H", len(inner)) + inner
        hs = bytes([1, (len(body) >> 16) & 0xFF, (len(body) >> 8) & 0xFF, len(body) & 0xFF]) + body
        return struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs
    sni = struct.pack("!H", 14) + b"\x00" + struct.pack("!H", 11) + b"example.com"
    ok_r = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    lq = (b"\x3f" + b"a" * 63) + (b"\x3f" + b"b" * 63) + (b"\x3e" + b"c" * 62) + b"\x00"
    bomb = bytearray(dq(lq, 0x1005, qd=1, an=25))
    for _ in range(25):
        bomb.extend(b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, 0))
    specs = [
        ("dns_loop", "adversarial", [_eth_ip4_udp(cip, sip, 51002, 53, dq(b"\xc0\x0c", 2))]),
        ("dns_mid_label", "adversarial", [_eth_ip4_udp(cip, sip, 51003, 53, dq(b"\x03abc\xc0\x0d", 3))]),
        ("dns_header_ptr", "adversarial", [_eth_ip4_udp(cip, sip, 51004, 53, dq(b"\xc0\x00", 4))]),
        ("dns_bomb_25rr", "adversarial", [_eth_ip4_udp(cip, sip, 51005, 53, bytes(bomb))]),
        ("http1_cl_te", "adversarial", _tcp_flow(cip, sip, 41002, 80, b"POST /smug HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", ok_r)),
        ("http1_dup_cl", "adversarial", _tcp_flow(cip, sip, 41003, 80, b"POST /dup HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello", ok_r)),
        ("http1_space_colon", "adversarial", _tcp_flow(cip, sip, 41004, 80, b"GET /spc HTTP/1.1\r\nHost : a\r\n\r\n", ok_r)),
        ("http1_bare_lf", "adversarial", _tcp_flow(cip, sip, 41005, 80, b"GET /lf HTTP/1.1\r\nHost: a\nX: b\r\n\r\n", ok_r)),
        ("tls_dup_sni", "adversarial", _tcp_flow(cip, sip, 44002, 443, tch([(0, sni), (0, sni)]))),
        ("tls_truncated", "adversarial", _tcp_flow(cip, sip, 44003, 443, tch([(0, sni)])[:-4])),
    ]
    out = []
    for nm, kind, frs in specs:
        p = tdp / f"{nm}.pcap"
        _write_pcap(p, frs)
        out.append((nm, kind, p))
    return out


def _test_nginx(img: str, be_port: int, tdp: pathlib.Path) -> dict:
    if not _pull(img):
        return {"image": img, "status": "pull_failed"}
    port = _free_port()
    cfg = tdp / f"ng_{port}.conf"
    cfg.write_text(
        "daemon off;\nworker_processes 1;\nerror_log /tmp/err.log;\npid /tmp/nginx.pid;\n"
        "events { worker_connections 64; }\n"
        f"http {{ access_log off; server {{ listen 127.0.0.1:{port}; location / {{ proxy_pass http://127.0.0.1:{be_port}; }} }} }}\n",
        encoding="utf-8",
    )
    ver = subprocess.run(["docker", "run", "--rm", img, "nginx", "-v"], capture_output=True, text=True).stderr.strip()
    cid = None
    try:
        cid = subprocess.check_output(
            ["docker", "run", "-d", "--rm", "--network", "host", "-v", f"{cfg}:/etc/nginx/nginx.conf:ro", img, "nginx", "-c", "/etc/nginx/nginx.conf"],
            text=True,
        ).strip()
        _wait_port(port)
        res = {}
        accepted_smug = []
        valid_ok = 0
        for name, kind, pl in HTTP_CASES:
            st = _send_raw(port, pl)
            acc = st.startswith(("HTTP/1.1 200", "HTTP/1.0 200"))
            res[name] = st
            if kind == "valid" and acc:
                valid_ok += 1
            if kind == "smuggling" and acc:
                accepted_smug.append(name)
        return {
            "image": img,
            "version": ver,
            "valid_accepted": f"{valid_ok}/3",
            "smuggling_rejected": f"{13 - len(accepted_smug)}/13",
            "smuggling_accepted_cases": accepted_smug,
            "statuses": res,
        }
    finally:
        if cid:
            subprocess.run(["docker", "stop", cid], capture_output=True)


def _test_haproxy(img: str, be_port: int, tdp: pathlib.Path) -> dict:
    if not _pull(img):
        return {"image": img, "status": "pull_failed"}
    port = _free_port()
    cfg = tdp / f"ha_{port}.cfg"
    cfg.write_text(
        "global\n  maxconn 64\n"
        "defaults\n  mode http\n  timeout connect 2s\n  timeout client 2s\n  timeout server 2s\n"
        f"frontend fe\n  bind 127.0.0.1:{port}\n  default_backend be\n"
        f"backend be\n  server s1 127.0.0.1:{be_port}\n",
        encoding="utf-8",
    )
    ver = subprocess.check_output(["docker", "run", "--rm", img, "haproxy", "-v"], text=True).splitlines()[0]
    cid = None
    try:
        cid = subprocess.check_output(
            ["docker", "run", "-d", "--rm", "--network", "host", "-v", f"{cfg}:/tmp/haproxy.cfg:ro", img, "haproxy", "-f", "/tmp/haproxy.cfg"],
            text=True,
        ).strip()
        _wait_port(port)
        res = {}
        accepted_smug = []
        valid_ok = 0
        for name, kind, pl in HTTP_CASES:
            st = _send_raw(port, pl)
            acc = st.startswith(("HTTP/1.1 200", "HTTP/1.0 200"))
            res[name] = st
            if kind == "valid" and acc:
                valid_ok += 1
            if kind == "smuggling" and acc:
                accepted_smug.append(name)
        return {
            "image": img,
            "version": ver,
            "valid_accepted": f"{valid_ok}/3",
            "smuggling_rejected": f"{13 - len(accepted_smug)}/13",
            "smuggling_accepted_cases": accepted_smug,
            "statuses": res,
        }
    finally:
        if cid:
            subprocess.run(["docker", "stop", cid], capture_output=True)


def _test_suricata(img: str, pcaps: list[tuple[str, str, pathlib.Path]], tdp: pathlib.Path) -> dict:
    if not _pull(img):
        return {"image": img, "status": "pull_failed"}
    ver = subprocess.check_output(["docker", "run", "--rm", img, "suricata", "-V"], text=True).strip()
    cfg = tdp / "suri.yaml"
    cfg.write_text(
        "%YAML 1.1\n---\n"
        "outputs:\n  - eve-log:\n      enabled: yes\n      filetype: regular\n      filename: eve.json\n"
        "      types:\n        - alert\n        - anomaly:\n            enabled: yes\n            types: { decode: yes, stream: yes, applayer: yes }\n"
        "        - dns\n        - http\n        - tls\n"
        "app-layer:\n  protocols:\n    dns: { enabled: yes }\n    http: { enabled: yes }\n    tls: { enabled: yes }\n"
        "default-rule-path: /nonexistent\n",
        encoding="utf-8",
    )
    flagged = []
    missed = []
    details = {}
    for nm, _, pcap in pcaps:
        out = tdp / f"su_{img.replace('/','_').replace(':','_')}_{nm}"
        out.mkdir(exist_ok=True)
        subprocess.run(
            ["docker", "run", "--rm", "-v", f"{cfg}:/tmp/suri.yaml:ro", "-v", f"{pcap}:/tmp/c.pcap:ro", "-v", f"{out}:/tmp/out", img,
             "suricata", "-c", "/tmp/suri.yaml", "-k", "none", "-r", "/tmp/c.pcap", "-l", "/tmp/out"],
            capture_output=True, text=True,
        )
        anoms = []
        eve = out / "eve.json"
        if eve.exists():
            for ln in eve.read_text(errors="replace").splitlines():
                if ln.strip():
                    ev = json.loads(ln)
                    if ev.get("event_type") == "anomaly":
                        anoms.append(ev.get("anomaly", {}).get("event", ""))
        details[nm] = anoms
        if anoms:
            flagged.append(nm)
        else:
            missed.append(nm)
    return {"image": img, "version": ver, "flagged": f"{len(flagged)}/{len(pcaps)}", "flagged_cases": flagged, "missed_cases": missed, "anomalies": details}


def _test_zeek(img: str, pcaps: list[tuple[str, str, pathlib.Path]], tdp: pathlib.Path) -> dict:
    if not _pull(img):
        return {"image": img, "status": "pull_failed"}
    ver = subprocess.check_output(["docker", "run", "--rm", img, "zeek", "--version"], text=True).strip()
    flagged, missed, details = [], [], {}
    for nm, _, pcap in pcaps:
        out = tdp / f"zk_{img.replace('/','_').replace(':','_')}_{nm}"
        out.mkdir(exist_ok=True)
        subprocess.run(
            ["docker", "run", "--rm", "-v", f"{pcap}:/tmp/c.pcap:ro", "-v", f"{out}:/tmp/out", "-w", "/tmp/out", img,
             "zeek", "-C", "-r", "/tmp/c.pcap"],
            capture_output=True, text=True,
        )
        weirds = []
        wl = out / "weird.log"
        if wl.exists():
            for ln in wl.read_text(errors="replace").splitlines():
                if ln and not ln.startswith("#"):
                    cols = ln.split("\t")
                    if len(cols) >= 7:
                        weirds.append(cols[6])
        details[nm] = weirds
        if weirds:
            flagged.append(nm)
        else:
            missed.append(nm)
    return {"image": img, "version": ver, "flagged": f"{len(flagged)}/{len(pcaps)}", "flagged_cases": flagged, "missed_cases": missed, "weird": details}


def _test_openssl(img: str, tdp: pathlib.Path) -> dict:
    if not _pull(img):
        return {"image": img, "status": "pull_failed"}
    d = tdp / "asn1_in"
    d.mkdir(exist_ok=True)
    for nm, _, raw in ASN1_CASES:
        (d / f"{nm}.der").write_bytes(raw)
    sh = (
        "apk add --no-cache -q openssl >/dev/null 2>&1 || true; "
        "openssl version; "
        "for nm in " + " ".join(c[0] for c in ASN1_CASES) + "; do "
        "  out=$(openssl asn1parse -inform DER -in /in/$nm.der 2>&1); rc=$?; "
        "  if [ $rc -eq 0 ] && ! echo \"$out\" | grep -qi 'error'; then echo \"CASE:$nm:ACC\"; else echo \"CASE:$nm:REJ\"; fi; "
        "done"
    )
    p = subprocess.run(["docker", "run", "--rm", "--network", "host", "-v", f"{d}:/in:ro", img, "sh", "-c", sh], capture_output=True, text=True)
    lines = p.stdout.splitlines()
    ver = lines[0] if lines else "unknown"
    verdicts = {}
    adv_rej = 0
    val_acc = 0
    for nm, kind, _ in ASN1_CASES:
        hit = next((ln for ln in lines if ln.startswith(f"CASE:{nm}:")), "")
        acc = hit.endswith(":ACC")
        verdicts[nm] = "accepted" if acc else "rejected"
        if kind == "valid" and acc:
            val_acc += 1
        if kind == "adversarial" and not acc:
            adv_rej += 1
    return {"image": img, "version": ver, "valid_accepted": f"{val_acc}/3", "adversarial_rejected": f"{adv_rej}/6", "verdicts": verdicts}


def main() -> None:
    be_port = _free_port()
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", be_port), _Echo)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    try:
        with tempfile.TemporaryDirectory() as td:
            tdp = pathlib.Path(td)
            pcaps = _build_ids_pcaps(tdp)

            print("Testing Nginx (5 versions)...", flush=True)
            nginx_res = [_test_nginx(t, be_port, tdp) for t in ("nginx:1.20-alpine", "nginx:1.22-alpine", "nginx:1.24-alpine", "nginx:1.26-alpine", "nginx:1.27-alpine")]
            print("Testing HAProxy (5 versions)...", flush=True)
            haproxy_res = [_test_haproxy(t, be_port, tdp) for t in ("haproxy:2.4-alpine", "haproxy:2.6-alpine", "haproxy:2.8-alpine", "haproxy:3.0-alpine", "haproxy:3.1-alpine")]
            print("Testing Suricata (3 versions)...", flush=True)
            suri_res = [_test_suricata(t, pcaps, tdp) for t in ("jasonish/suricata:6.0", "jasonish/suricata:7.0", "jasonish/suricata:8.0")]
            print("Testing Zeek (3 versions + native 9.0.2 in suricata_zeek_report.json)...", flush=True)
            zeek_res = [_test_zeek(t, pcaps, tdp) for t in ("zeek/zeek:6.0", "zeek/zeek:7.0", "zeek/zeek:8.0")]
            print("Testing OpenSSL (4 Alpine generations)...", flush=True)
            ossl_res = [_test_openssl(t, tdp) for t in ("alpine:3.16", "alpine:3.18", "alpine:3.20", "alpine:3.21")]
    finally:
        httpd.shutdown()

    report = {
        "harness": "multiversion_docker_matrix",
        "scope_note": "Strictly loopback/offline evaluation across pinned historical + current official Docker images; containers run with --rm and are stopped immediately. Ubuntu 22.04 host results (nginx 1.18.0, suricata 6.0.4, zeek 9.0.2, openssl 3.0.2) live in the companion reports.",
        "nginx": nginx_res,
        "haproxy": haproxy_res,
        "suricata": suri_res,
        "zeek": zeek_res,
        "openssl": ossl_res,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for k in ("nginx", "haproxy", "suricata", "zeek", "openssl"):
        print(f"=== {k.upper()} ===")
        for item in report[k]:
            print(" ", item.get("image"), "->", item.get("version", item.get("status")),
                  item.get("smuggling_rejected") or item.get("flagged") or item.get("adversarial_rejected") or "",
                  item.get("smuggling_accepted_cases", ""))


if __name__ == "__main__":
    main()
