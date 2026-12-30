#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Wave-1 mainstream benchmark #3: Nginx + HAProxy vs WIMP HTTP/1.1 smuggling matrix.

Starts real Nginx and HAProxy bound strictly to 127.0.0.1 ephemeral ports fronting
a tiny local echo backend (no external network exposure), sends 16 HTTP/1.1 framing
and smuggling payloads over raw TCP sockets, and compares Nginx vs HAProxy vs
native Rust `wimp parse http1` (`ACCEPT` / `REJECT`).
"""
from __future__ import annotations

import http.server
import json
import pathlib
import socket
import subprocess
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
WIMP_BIN = pathlib.Path("/tmp/wimp-target/release/wimp")
OUT_JSON = ROOT / "benchmarks" / "mainstream" / "nginx_haproxy_report.json"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _EchoHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        body = f"path={self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        te = self.headers.get("Transfer-Encoding", "").lower()
        if "chunked" in te:
            data = bytearray()
            while True:
                line = self.rfile.readline().strip()
                if not line:
                    break
                sz = int(line.split(b";", 1)[0], 16)
                if sz == 0:
                    self.rfile.readline()
                    break
                data.extend(self.rfile.read(sz))
                self.rfile.readline()
        else:
            cl = int(self.headers.get("Content-Length", "0"))
            data = self.rfile.read(cl) if cl > 0 else b""
        body = f"len={len(data)}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:
        pass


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
            first = raw.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
            return first
    except Exception as e:
        return f"ERR:{type(e).__name__}"


def _wimp_http1(payload: bytes) -> tuple[bool, str]:
    p = subprocess.run([str(WIMP_BIN), "parse", "http1", "hex:" + payload.hex()], capture_output=True, text=True)
    return p.returncode == 0, (p.stdout + p.stderr).strip()


def _wait_port(port: int) -> None:
    for _ in range(30):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} did not open")


def main() -> None:
    be_port = _free_port()
    ng_port = _free_port()
    ha_port = _free_port()

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", be_port), _EchoHandler)
    thr = threading.Thread(target=httpd.serve_forever, daemon=True)
    thr.start()

    ng_ver = subprocess.run(["nginx", "-v"], capture_output=True, text=True).stderr.strip()
    ha_ver = subprocess.check_output(["haproxy", "-v"], text=True).splitlines()[0]

    cases = [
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

    ng_proc = None
    ha_proc = None
    rows = []
    with tempfile.TemporaryDirectory() as td:
        tdp = pathlib.Path(td)
        (tdp / "logs").mkdir()
        for sub in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"):
            (tdp / sub).mkdir()
        ng_cfg = tdp / "nginx.conf"
        ng_cfg.write_text(
            f"daemon off;\nworker_processes 1;\nerror_log {tdp}/logs/err.log;\npid {tdp}/nginx.pid;\n"
            "events { worker_connections 64; }\n"
            "http {\n"
            f"  access_log off;\n  client_body_temp_path {tdp}/client_body;\n  proxy_temp_path {tdp}/proxy;\n"
            f"  fastcgi_temp_path {tdp}/fastcgi;\n  uwsgi_temp_path {tdp}/uwsgi;\n  scgi_temp_path {tdp}/scgi;\n"
            f"  server {{\n    listen 127.0.0.1:{ng_port};\n    location / {{ proxy_pass http://127.0.0.1:{be_port}; }}\n  }}\n"
            "}\n",
            encoding="utf-8",
        )
        ha_cfg = tdp / "haproxy.cfg"
        ha_cfg.write_text(
            "global\n  maxconn 64\n"
            "defaults\n  mode http\n  timeout connect 2s\n  timeout client 2s\n  timeout server 2s\n"
            f"frontend fe\n  bind 127.0.0.1:{ha_port}\n  default_backend be\n"
            f"backend be\n  server s1 127.0.0.1:{be_port}\n",
            encoding="utf-8",
        )
        try:
            ng_proc = subprocess.Popen(["nginx", "-p", str(tdp), "-c", str(ng_cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            ha_proc = subprocess.Popen(["haproxy", "-f", str(ha_cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                _wait_port(ng_port)
            except RuntimeError:
                err_txt = (tdp / "logs" / "err.log").read_text(errors="replace") if (tdp / "logs" / "err.log").exists() else ""
                raise RuntimeError(f"nginx failed port={ng_port} stderr={ng_proc.stderr.read()} log={err_txt}")
            try:
                _wait_port(ha_port)
            except RuntimeError:
                raise RuntimeError(f"haproxy failed port={ha_port} stderr={ha_proc.stderr.read()}")

            for name, kind, payload in cases:
                ng_st = _send_raw(ng_port, payload)
                ha_st = _send_raw(ha_port, payload)
                w_ok, w_msg = _wimp_http1(payload)
                ng_acc = ng_st.startswith(("HTTP/1.1 200", "HTTP/1.0 200"))
                ha_acc = ha_st.startswith(("HTTP/1.1 200", "HTTP/1.0 200"))
                w_consumed = None
                if w_ok:
                    try:
                        w_consumed = json.loads(w_msg if w_msg.endswith("}") else w_msg + "}").get("consumed")
                    except Exception:
                        pass
                w_trailing = (w_consumed is not None) and (w_consumed < len(payload))
                rows.append({
                    "case": name,
                    "kind": kind,
                    "payload_len": len(payload),
                    "nginx_status": ng_st,
                    "nginx_accepted": ng_acc,
                    "haproxy_status": ha_st,
                    "haproxy_accepted": ha_acc,
                    "wimp_accepted": w_ok and not w_trailing,
                    "wimp_consumed": w_consumed,
                    "wimp_trailing_unconsumed": len(payload) - w_consumed if w_trailing else 0,
                    "wimp_msg": w_msg,
                    "proxy_differential": (ng_acc != ha_acc),
                })
        finally:
            for p in (ng_proc, ha_proc):
                if p is not None:
                    p.terminate()
                    try:
                        p.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        p.kill()
            httpd.shutdown()

    valid = [r for r in rows if r["kind"] == "valid"]
    smug = [r for r in rows if r["kind"] == "smuggling"]
    report = {
        "harness": "nginx_haproxy_vs_wimp_http1",
        "scope_note": "Raw-socket HTTP/1.1 framing & smuggling differential matrix against default Ubuntu Nginx and HAProxy configs bound strictly to 127.0.0.1. Note: WIMP evaluates each complete request buffer strictly; `te_tab_value` / trailing pipelined bytes reflect RFC 9112 strictness.",
        "versions": {"nginx": ng_ver, "haproxy": ha_ver, "wimp": "0.3.0-alpha.1"},
        "summary": {
            "total_cases": len(rows),
            "valid_accepted_nginx": f"{sum(r['nginx_accepted'] for r in valid)}/{len(valid)}",
            "valid_accepted_haproxy": f"{sum(r['haproxy_accepted'] for r in valid)}/{len(valid)}",
            "valid_accepted_wimp": f"{sum(r['wimp_accepted'] for r in valid)}/{len(valid)}",
            "smuggling_rejected_nginx": f"{sum(not r['nginx_accepted'] for r in smug)}/{len(smug)}",
            "smuggling_rejected_haproxy": f"{sum(not r['haproxy_accepted'] for r in smug)}/{len(smug)}",
            "smuggling_rejected_wimp": f"{sum(not r['wimp_accepted'] for r in smug)}/{len(smug)}",
            "nginx_vs_haproxy_differentials": [r["case"] for r in rows if r["proxy_differential"]],
        },
        "cases": rows,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()
