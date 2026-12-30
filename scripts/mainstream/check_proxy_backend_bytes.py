#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Inspect exact raw bytes forwarded by Nginx 1.27.5 and HAProxy 3.1.17 to a raw-TCP backend.

Closes Wave-1 F2/F3 ambiguity by distinguishing harmless RFC normalization (e.g., stripping
a conflicting header or rewriting bare LF to CRLF) from actual raw smuggling / desync bytes
forwarded to the upstream socket. Runs strictly on 127.0.0.1 using cached images in the
isolated dockerd socket (`/tmp/wimp-docker.sock`).
"""
from __future__ import annotations

import json
import os
import pathlib
import socket
import subprocess
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT_JSON = ROOT / "benchmarks" / "mainstream" / "proxy_backend_bytes.json"
DOCKER_SOCK = os.environ.get("WIMP_DOCKER_SOCK", "unix:///tmp/wimp-docker.sock")

CASES = [
    ("valid_get", b"GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    ("cl_te_smuggle", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"),
    ("te_cl_smuggle", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\nConnection: close\r\n\r\n0\r\n\r\nX"),
    ("dup_cl_same", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"),
    ("te_tab_value", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding:\tchunked\r\nConnection: close\r\n\r\n0\r\n\r\n"),
    ("bare_lf_header", b"GET / HTTP/1.1\r\nHost: 127.0.0.1\nX-Smug: 1\r\nConnection: close\r\n\r\n"),
    ("chunk_trailing_smuggled", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\nSMUGGLED"),
    ("pipeline_te_cl_desync", b"POST /a HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nXGET /victim HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    ("pipeline_chunk_trail_desync", b"POST /a HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _CaptureBackend:
    """Raw TCP server recording exact bytes received per connection."""

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.sock.settimeout(0.2)
        self.port = int(self.sock.getsockname()[1])
        self._stop = False
        self.captured: list[bytes] = []
        self._lock = threading.Lock()
        self._thr = threading.Thread(target=self._loop, daemon=True)
        self._thr.start()

    def clear(self) -> None:
        with self._lock:
            self.captured.clear()

    def snapshot(self) -> list[bytes]:
        with self._lock:
            return list(self.captured)

    def _loop(self) -> None:
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(0.4)
        buf = bytearray()
        try:
            while True:
                try:
                    d = conn.recv(8192)
                except socket.timeout:
                    break
                if not d:
                    break
                buf.extend(d)
                # Once headers arrived and it's not chunked/has short body, give brief grace for extra smuggled bytes
                if b"\r\n\r\n" in buf or b"\n\n" in buf:
                    if len(buf) >= 16:
                        conn.settimeout(0.15)
            with self._lock:
                self.captured.append(bytes(buf))
            resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            conn.sendall(resp)
        except OSError:
            if buf:
                with self._lock:
                    self.captured.append(bytes(buf))
        finally:
            conn.close()

    def close(self) -> None:
        self._stop = True
        self.sock.close()
        self._thr.join(timeout=1.0)


def _wait_port(port: int) -> None:
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"proxy port {port} did not open")


def _send_raw(port: int, payload: bytes) -> str:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            s.settimeout(1.2)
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
    except Exception as exc:
        return f"ERR:{type(exc).__name__}"


def _analyze_backend(frames: list[bytes]) -> dict[str, object]:
    if not frames:
        return {"forwarded": False, "conn_count": 0, "raw_preview": "", "has_smuggled_token": False, "has_both_cl_te": False, "has_dup_cl": False, "has_bare_lf": False}
    joined = b"\n---CONN---\n".join(frames)
    hdr_block = frames[0].split(b"\r\n\r\n", 1)[0]
    hdr_lc = hdr_block.lower()
    cl_cnt = sum(1 for ln in hdr_lc.split(b"\r\n") if ln.startswith(b"content-length:"))
    has_te = any(ln.startswith(b"transfer-encoding:") for ln in hdr_lc.split(b"\r\n"))
    # Detect bare LF inside header block (LF not preceded by CR)
    has_bare_lf = False
    for i, b in enumerate(hdr_block):
        if b == 0x0A and (i == 0 or hdr_block[i - 1] != 0x0D):
            has_bare_lf = True
            break
    body = frames[0].split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in frames[0] else b""
    return {
        "forwarded": True,
        "conn_count": len(frames),
        "bytes_total": sum(len(f) for f in frames),
        "has_both_cl_te": cl_cnt > 0 and has_te,
        "cl_header_count": cl_cnt,
        "has_te_header": has_te,
        "has_bare_lf": has_bare_lf,
        "has_smuggled_token": (b"SMUGGLED" in joined or b"XGET /victim" in joined or b"GET /smuggled" in joined or body == b"X" or b"\r\nX" in joined),
        "has_x_smug_header": b"x-smug" in hdr_lc,
        "raw_preview": joined.decode("latin-1", errors="replace")[:500],
    }


def _run_proxy(image: str, kind: str, backend: _CaptureBackend) -> dict[str, object]:
    port = _free_port()
    with tempfile.TemporaryDirectory() as td:
        tdp = pathlib.Path(td)
        if kind == "nginx":
            cfg = tdp / "nginx.conf"
            cfg.write_text(
                "daemon off;\nworker_processes 1;\nerror_log /dev/stderr warn;\npid /tmp/nginx.pid;\n"
                "events { worker_connections 64; }\n"
                "http {\n"
                "  access_log off;\n"
                "  client_body_temp_path /tmp/cb;\n  proxy_temp_path /tmp/pr;\n"
                "  fastcgi_temp_path /tmp/fc;\n  uwsgi_temp_path /tmp/uw;\n  scgi_temp_path /tmp/sc;\n"
                f"  server {{\n    listen 127.0.0.1:{port};\n"
                f"    location / {{ proxy_http_version 1.1; proxy_set_header Connection close; proxy_pass http://127.0.0.1:{backend.port}; }}\n"
                "  }\n}\n",
                encoding="utf-8",
            )
            cmd = [
                "docker", "-H", DOCKER_SOCK, "run", "--rm", "--network", "host",
                "-v", f"{cfg}:/etc/nginx/nginx.conf:ro",
                image, "sh", "-c", "mkdir -p /tmp/cb /tmp/pr /tmp/fc /tmp/uw /tmp/sc && exec nginx -c /etc/nginx/nginx.conf",
            ]
            ver_cmd = ["docker", "-H", DOCKER_SOCK, "run", "--rm", image, "nginx", "-v"]
        else:
            cfg = tdp / "haproxy.cfg"
            cfg.write_text(
                "global\n  maxconn 64\n"
                "defaults\n  mode http\n  timeout connect 2s\n  timeout client 3s\n  timeout server 3s\n"
                f"frontend fe\n  bind 127.0.0.1:{port}\n  default_backend be\n"
                f"backend be\n  server s1 127.0.0.1:{backend.port}\n",
                encoding="utf-8",
            )
            cmd = [
                "docker", "-H", DOCKER_SOCK, "run", "--rm", "--network", "host",
                "-v", f"{cfg}:/usr/local/etc/haproxy/haproxy.cfg:ro",
                image, "haproxy", "-f", "/usr/local/etc/haproxy/haproxy.cfg",
            ]
            ver_cmd = ["docker", "-H", DOCKER_SOCK, "run", "--rm", image, "haproxy", "-v"]

        ver_out = subprocess.run(ver_cmd, capture_output=True, text=True)
        version = ((ver_out.stdout or "") + (ver_out.stderr or "")).strip().splitlines()[0]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        results: dict[str, object] = {}
        try:
            try:
                _wait_port(port)
            except RuntimeError as exc:
                err_txt = ""
                if proc.poll() is not None:
                    err_txt = (proc.stderr.read() if proc.stderr else "") + (proc.stdout.read() if proc.stdout else "")
                raise RuntimeError(f"{exc} ({image}): {err_txt.strip()[:400]}") from exc
            for name, payload in CASES:
                backend.clear()
                client_status = _send_raw(port, payload)
                time.sleep(0.2)
                results[name] = {
                    "client_status": client_status,
                    "backend": _analyze_backend(backend.snapshot()),
                }
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        return {"image": image, "version": version, "cases": results}


def main() -> None:
    backend = _CaptureBackend()
    try:
        ng20_res = _run_proxy("nginx:1.20-alpine", "nginx", backend)
        nginx_res = _run_proxy("nginx:1.27-alpine", "nginx", backend)
        ha24_res = _run_proxy("haproxy:2.4-alpine", "haproxy", backend)
        haproxy_res = _run_proxy("haproxy:3.1-alpine", "haproxy", backend)
    finally:
        backend.close()
    report = {
        "scope": "Raw upstream TCP bytes + pipelined desync probes captured behind Nginx 1.20/1.27-alpine and HAProxy 2.4/3.1-alpine (loopback only)",
        "proxies": [ng20_res, nginx_res, ha24_res, haproxy_res],
    }
    OUT_JSON.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    summary = {}
    for p in report["proxies"]:
        summary[p["image"]] = {
            "version": p["version"],
            "forwarded_adversarial": [
                k for k, v in p["cases"].items()
                if k != "valid_get" and v["backend"]["forwarded"]
            ],
            "both_cl_te_forwarded": [k for k, v in p["cases"].items() if v["backend"]["has_both_cl_te"]],
            "smuggled_token_forwarded": [k for k, v in p["cases"].items() if v["backend"]["has_smuggled_token"]],
            "bare_lf_forwarded": [k for k, v in p["cases"].items() if v["backend"]["has_bare_lf"]],
        }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
