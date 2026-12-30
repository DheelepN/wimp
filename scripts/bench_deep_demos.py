#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Benchmark and verification harness for all 6 WIMP v0.3 deep demos.

Produces `benchmarks/deep_demos_report.json` with:
  1. Polyglot drop-in (`ctypes` `libwimp_runtime.so` `wimp_validate_ext_json`)
     vs pure-Python `wimp.validators_ext` across all 5 extended validators.
  2. Edge / API Gateway (`http1`, `tls` 1-byte NeedMore streaming, `--strict-eof`).
  3. OT / ICS (`modbus`, `dnp3`, `mqtt`) throughput + C11 `-Wall -Wextra -Werror`
     header & ABI link verification.
  4. Air-Gapped SOC binary triage (`pcap`, `pcapng`, `elf64`, `pe`, `zip`, `asn1`).
  5. C2CPO M2M epoch-rotating codec prototype stats (`demos/c2cpo_m2m_demo.py`).
"""
from __future__ import annotations

import ctypes
import importlib.util
import json
import os
import platform
import struct
import subprocess
import tempfile
import time
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from wimp.runtime import SecError
from wimp.validators_ext import (
    parse_email_addr,
    parse_public_ip,
    parse_safe_url,
    parse_strict_json,
    parse_strict_utf8,
)

# Load C2CPO demo
_c2cpo_spec = importlib.util.spec_from_file_location("c2cpo_m2m_demo", ROOT / "demos" / "c2cpo_m2m_demo.py")
assert _c2cpo_spec and _c2cpo_spec.loader
c2cpo = importlib.util.module_from_spec(_c2cpo_spec)
sys.modules["c2cpo_m2m_demo"] = c2cpo
_c2cpo_spec.loader.exec_module(c2cpo)


class _SecBuf(ctypes.Structure):
    _fields_ = [("ptr", ctypes.c_void_p), ("len", ctypes.c_size_t), ("cap", ctypes.c_size_t)]


def _find_artifact(name: str) -> Path:
    for cand in [
        Path.home() / ".cache" / "wimp-target" / "release" / name,
        ROOT / "wimp-rs" / "target" / "release" / name,
    ]:
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"missing release artifact {name}")


def _make_tls_client_hello() -> bytes:
    host = b"edge.example.com"
    sni_e = b"\x00" + struct.pack(">H", len(host)) + host
    sni_ext = struct.pack(">H", len(sni_e)) + sni_e
    exts = struct.pack(">HH", 0, len(sni_ext)) + sni_ext
    body = struct.pack(">H", 0x0303) + b"\x42" * 32 + b"\x00" + struct.pack(">HH", 2, 0x1301) + b"\x01\x00"
    body += struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def _make_minimal_pcap() -> bytes:
    gh = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pkt = b"\xff" * 6 + b"\x00" * 6 + b"\x08\x00" + b"\x45\x00\x00\x14" + b"\x00" * 16
    ph = struct.pack("<IIII", 1700000000, 0, len(pkt), len(pkt))
    return gh + ph + pkt


def _make_minimal_pcapng() -> bytes:
    shb_body = struct.pack("<IHHiQ", 0x1A2B3C4D, 1, 0, 0, 0)
    shb_len = 8 + len(shb_body) + 4
    return struct.pack("<II", 0x0A0D0D0A, shb_len) + shb_body + struct.pack("<I", shb_len)


def _make_minimal_elf64() -> bytes:
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2  # ELFCLASS64
    hdr[5] = 1  # ELFDATA2LSB
    hdr[6] = 1  # EV_CURRENT
    struct.pack_into("<HHIQQQIHHHHHH", hdr, 16, 2, 62, 1, 0x401000, 64, 0, 0, 64, 56, 0, 64, 0, 0)
    return bytes(hdr)


def _make_minimal_pe() -> bytes:
    # Bare PE\0\0 signature + 20-byte COFF header matching PeCoffHeader::parse
    return b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 3, 0, 0, 0, 0, 0x0022)


def _make_minimal_zip() -> bytes:
    name = b"sample.bin"
    return struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, 0, 0, 0, 4, 4, len(name), 0) + name + b"DATA"


def _make_valid_dnp3() -> bytes:
    # Start bytes 0x05 0x64 on wire (big-endian sync), LE len/ctrl/dst/src + CRC-16/DNP3
    hdr = bytearray(b"\x05\x64" + struct.pack("<BBHH", 5, 0xC0, 1, 2))
    crc = 0
    for b in hdr:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if (crc & 1) else (crc >> 1)
    crc = (~crc) & 0xFFFF
    return bytes(hdr) + struct.pack("<H", crc)


def _bench_pair(fn, iters: int) -> dict[str, float]:
    t0 = time.perf_counter()
    for _ in range(iters):
        fn()
    dt = time.perf_counter() - t0
    return {"iters": iters, "us_per_op": round(dt * 1e6 / iters, 3), "ops_per_sec": round(iters / dt, 1)}


def main() -> None:
    so_path = _find_artifact("libwimp_runtime.so")
    wimp_bin = _find_artifact("wimp")
    lib = ctypes.CDLL(str(so_path))
    lib.wimp_validate_ext_json.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(_SecBuf)]
    lib.wimp_validate_ext_json.restype = ctypes.c_int
    lib.wimp_parse_json.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(_SecBuf)]
    lib.wimp_parse_json.restype = ctypes.c_int
    lib.wimp_free_buf.argtypes = [_SecBuf]
    lib.wimp_free_buf.restype = None

    def rust_ext(kind_b: bytes, data: bytes) -> int:
        out = _SecBuf()
        rc = lib.wimp_validate_ext_json(kind_b, len(kind_b), data, len(data), ctypes.byref(out))
        if rc == 0:
            lib.wimp_free_buf(out)
        return rc

    def rust_proto(proto_b: bytes, data: bytes) -> tuple[int, str]:
        out = _SecBuf()
        rc = lib.wimp_parse_json(proto_b, len(proto_b), data, len(data), ctypes.byref(out))
        if rc == 0:
            txt = ctypes.string_at(out.ptr, out.len).decode("utf-8")
            lib.wimp_free_buf(out)
            return rc, txt
        return rc, ""

    # 1. Extended validator benchmarks (ctypes Rust drop-in vs pure Python)
    iters = 20_000
    validator_specs = [
        ("strict_json_valid", b"strict_json", br'{"tool":"lookup","args":{"host":"api.example.com","ids":[1,2,3]}}', lambda d: parse_strict_json(d)),
        ("strict_json_dup_reject", b"strict_json", br'{"role":"user","role":"admin"}', lambda d: parse_strict_json(d)),
        ("safe_url_valid", b"safe_url", b"https://api.example.com:8443/v1/query?k=v", lambda d: parse_safe_url(d.decode())),
        ("safe_url_imds_reject", b"safe_url", b"http://169.254.169.254/latest/meta-data/", lambda d: parse_safe_url(d.decode())),
        ("public_ip_valid", b"public_ip", b"93.184.216.34", lambda d: parse_public_ip(d.decode())),
        ("strict_utf8_bidi_reject", b"strict_utf8", "alert \u202e evil".encode("utf-8"), lambda d: parse_strict_utf8(d)),
        ("email_addr_valid", b"email_addr", b"alice.bob+tag@example.com", lambda d: parse_email_addr(d.decode())),
    ]
    validator_bench: dict[str, dict[str, object]] = {}
    for label, kind_b, sample, py_fn in validator_specs:
        def _py_call(f=py_fn, s=sample):
            try:
                f(s)
            except SecError:
                pass
        py_res = _bench_pair(_py_call, iters)
        rs_res = _bench_pair(lambda kb=kind_b, s=sample: rust_ext(kb, s), iters)
        speedup = round(py_res["us_per_op"] / max(rs_res["us_per_op"], 1e-6), 2)
        validator_bench[label] = {
            "python_us_per_op": py_res["us_per_op"],
            "rust_ctypes_us_per_op": rs_res["us_per_op"],
            "rust_ctypes_ops_per_sec": rs_res["ops_per_sec"],
            "speedup_x": speedup,
            "rust_rc": rust_ext(kind_b, sample),
        }

    # 2. Protocol & Binary Triage benchmarks (via wimp_parse_json ctypes)
    proto_samples = [
        ("http1", b"GET /health HTTP/1.1\r\nHost: edge.example.com\r\n\r\n"),
        ("tls", _make_tls_client_hello()),
        ("modbus", struct.pack(">HHHBBHH", 1, 0, 6, 1, 3, 0, 2)),
        ("dnp3", _make_valid_dnp3()),
        ("mqtt", b"\x10\x04test"),
        ("pcap", _make_minimal_pcap()),
        ("pcapng", _make_minimal_pcapng()),
        ("elf64", _make_minimal_elf64()),
        ("pe", _make_minimal_pe()),
        ("zip", _make_minimal_zip()),
        ("asn1", b"\x02\x01\x05"),
    ]
    proto_bench: dict[str, dict[str, object]] = {}
    for name, payload in proto_samples:
        pb = name.encode("ascii")
        rc, js = rust_proto(pb, payload)
        res = _bench_pair(lambda p=pb, d=payload: rust_proto(p, d), 20_000)
        proto_bench[name] = {
            "accepted": rc == 0 and '"status":"ok"' in js,
            "bytes": len(payload),
            "us_per_op": res["us_per_op"],
            "ops_per_sec": res["ops_per_sec"],
        }

    # 3. TLS 1-byte NeedMore streaming check + --strict-eof trailing-byte check
    tls_full = _make_tls_client_hello()
    need_more_ok = 0
    for cut in range(1, len(tls_full)):
        rc, js = rust_proto(b"tls", tls_full[:cut])
        if rc == 0 and '"status":"need_more"' in js:
            need_more_ok += 1
    strict_eof_cases = {}
    for label, proto, hex_ok, hex_bad in [
        ("asn1_trailing", "asn1", "hex:020105", "hex:02010500"),
        ("tls_trailing", "tls", "hex:" + tls_full.hex(), "hex:" + (tls_full + b"\x00").hex()),
        ("http1_trailing", "http1", "text:GET / HTTP/1.1\r\nHost: a\r\n\r\n", "text:GET / HTTP/1.1\r\nHost: a\r\n\r\nSMUGGLE"),
        ("strict_json_trailing", "strict_json", 'text:{"a":1}', 'text:{"a":1} extra'),
    ]:
        r_ok = subprocess.run([str(wimp_bin), "parse", "--strict-eof", proto, hex_ok], capture_output=True, text=True)
        r_bad = subprocess.run([str(wimp_bin), "parse", "--strict-eof", proto, hex_bad], capture_output=True, text=True)
        strict_eof_cases[label] = {"valid_rc": r_ok.returncode, "trailing_rc": r_bad.returncode, "closed": r_ok.returncode == 0 and r_bad.returncode != 0}

    # 4. C11 -Wall -Wextra -Werror compile & link smoke (OT/ICS generated header + wimp_validate_ext_json ABI)
    c11_ok = False
    c11_detail = ""
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        subprocess.run([str(wimp_bin), "build", str(ROOT / "demos" / "ot_ics_gateway.wimp"), "--target", "c-header", "-o", str(tdp / "gen")], check=True, capture_output=True)
        c_src = tdp / "abi_smoke.c"
        c_src.write_text(
            '#include <stdint.h>\n#include <stddef.h>\n#include <stdio.h>\n#include <string.h>\n'
            '#include "gen/wimp_gen.h"\n'
            'extern int32_t wimp_validate_ext_json(const uint8_t*, size_t, const uint8_t*, size_t, SecBuf*);\n'
            'int main(void) {\n'
            '  const char *k = "safe_url";\n'
            '  const char *ok_u = "https://example.com/ok";\n'
            '  const char *bad_u = "http://169.254.169.254/latest/meta-data/";\n'
            '  SecBuf out = {0};\n'
            '  if (wimp_validate_ext_json((const uint8_t*)k, strlen(k), (const uint8_t*)ok_u, strlen(ok_u), &out) != 0) return 1;\n'
            '  wimp_free_buf(out);\n'
            '  if (wimp_validate_ext_json((const uint8_t*)k, strlen(k), (const uint8_t*)bad_u, strlen(bad_u), &out) == 0) return 2;\n'
            '  printf("C11_ABI_OK\\n");\n'
            '  return 0;\n'
            '}\n',
            encoding="utf-8",
        )
        exe = tdp / "abi_smoke"
        comp = subprocess.run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(c_src), f"-I{tdp}", str(so_path), f"-Wl,-rpath,{so_path.parent}", "-o", str(exe)], capture_output=True, text=True)
        if comp.returncode == 0:
            run = subprocess.run([str(exe)], capture_output=True, text=True)
            c11_ok = run.returncode == 0 and "C11_ABI_OK" in run.stdout
            c11_detail = run.stdout.strip() or run.stderr.strip()
        else:
            c11_detail = comp.stderr.strip()

    report = {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "wimp_bin": wimp_bin.name,
        "runtime_so": so_path.name,
        "validator_dropin_bench": validator_bench,
        "protocol_and_triage_bench": proto_bench,
        "tls_1byte_need_more": f"{need_more_ok}/{len(tls_full) - 1}",
        "strict_eof_checks": strict_eof_cases,
        "c11_werror_ot_header_and_abi": {"passed": c11_ok, "detail": c11_detail},
        "c2cpo_m2m_prototype": c2cpo.run_demo(),
    }
    out_path = ROOT / "benchmarks" / "deep_demos_report.json"
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"wrote": str(out_path), "c11_ok": c11_ok, "tls_need_more": report["tls_1byte_need_more"], "strict_eof_all_closed": all(v["closed"] for v in strict_eof_cases.values())}, indent=2))


if __name__ == "__main__":
    main()
