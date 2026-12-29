#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Honest reproducible benchmark suite comparing WIMP native Rust vs C11 -O3 vs Python.

External tools not installed on the current host are explicitly marked `available: false`
and never fabricated.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import platform
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from wimp.runtime import DnsMessage

DNS_SAMPLE = b"\x12\x34\x01\x20\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"

C11_DNS_SRC = r"""
#define _POSIX_C_SOURCE 199309L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int validate_dns_min(const uint8_t *buf, size_t len) {
    if (len < 12) return -1;
    uint16_t qd = (uint16_t)((buf[4] << 8) | buf[5]);
    size_t pos = 12;
    for (uint16_t q = 0; q < qd; q++) {
        size_t wire = 1;
        for (;;) {
            if (pos >= len) return -1;
            uint8_t b = buf[pos++];
            if ((b & 0xC0) != 0) return -1;
            if (b == 0) break;
            wire += (size_t)b + 1;
            if (wire > 255 || pos + b > len) return -1;
            pos += b;
        }
        if (pos + 4 > len) return -1;
        pos += 4;
    }
    return pos == len ? 0 : -1;
}

int main(int argc, char **argv) {
    size_t iters = (argc > 1) ? (size_t)strtoull(argv[1], NULL, 10) : 1000000ULL;
    const uint8_t pkt[] = {0x12,0x34,0x01,0x20,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x07,'e','x','a','m','p','l','e',0x03,'c','o','m',0x00,0x00,0x01,0x00,0x01};
    volatile int sink = 0;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (size_t i = 0; i < iters; i++) {
        sink += validate_dns_min(pkt, sizeof(pkt));
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double dt = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) * 1e-9;
    printf("{\"iters\": %zu, \"pps\": %.1f, \"ns_per_op\": %.2f, \"sink\": %d}\n", iters, (double)iters / dt, dt * 1e9 / (double)iters, sink);
    return 0;
}
"""


def _bench_c11(iters: int) -> dict:
    cc = shutil.which("gcc") or shutil.which("clang")
    if not cc or platform.system().lower() == "windows":
        return {"available": False, "reason": "no POSIX gcc/clang with clock_gettime"}
    with tempfile.TemporaryDirectory() as td:
        src = pathlib.Path(td) / "dns_c11.c"
        exe = pathlib.Path(td) / "dns_c11"
        src.write_text(C11_DNS_SRC, encoding="utf-8")
        c = subprocess.run([cc, "-std=c11", "-O3", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(exe)], capture_output=True, text=True)
        if c.returncode != 0:
            return {"available": False, "reason": c.stderr.strip()[:200]}
        r = subprocess.run([str(exe), str(iters)], capture_output=True, text=True, check=True)
        d = json.loads(r.stdout)
        d["available"] = True
        d["compiler"] = cc
        return d


def _bench_python(iters: int) -> dict:
    py_n = min(iters, 50_000)
    # Minimal unvalidated struct unpack
    t0 = time.perf_counter()
    for _ in range(py_n):
        _ = struct.unpack_from("!HHHHHH", DNS_SAMPLE, 0)
    dt_struct = time.perf_counter() - t0

    # Pure Python WIMP DnsMessage.parse
    trials = []
    for _ in range(3):
        t0 = time.perf_counter()
        for _ in range(py_n // 5):
            DnsMessage.parse(DNS_SAMPLE, expand_budget=4096)
        trials.append(time.perf_counter() - t0)
    med = statistics.median(trials)
    ops = py_n // 5
    return {
        "available": True,
        "python_version": platform.python_version(),
        "struct_unvalidated_pps": round(py_n / dt_struct, 1),
        "wimp_py_dns_pps": round(ops / med, 1),
        "wimp_py_dns_us": round(med * 1e6 / ops, 2),
    }


def _bench_rust_bin(wimp_bin: pathlib.Path | None) -> dict:
    candidates = [wimp_bin] if wimp_bin else [
        REPO / "wimp-rs/target/release/wimp",
        pathlib.Path("/tmp/wimp-target/release/wimp"),
    ]
    for cand in candidates:
        if cand and cand.exists():
            r = subprocess.run([str(cand), "bench"], capture_output=True, text=True, check=True)
            data = json.loads(r.stdout)
            data["available"] = True
            data["binary"] = str(cand)
            return data
    return {"available": False, "reason": "compiled wimp binary not found"}


def _probe_external() -> dict:
    tools = {
        "tshark": shutil.which("tshark"),
        "spicyc": shutil.which("spicyc"),
        "kaitai-struct-compiler": shutil.which("ksc"),
        "everparse": shutil.which("everparse"),
    }
    py_mods = {}
    for mod in ("scapy", "dns"):
        try:
            __import__(mod)
            py_mods[mod] = True
        except ImportError:
            py_mods[mod] = False
    return {
        "cli": {k: {"available": v is not None, "path": v} for k, v in tools.items()},
        "python_modules": {k: {"available": v} for k, v in py_mods.items()},
        "rust_competitors_note": "nom/deku/httparse/hickory-dns require crates.io network fetch; marked unmeasured offline.",
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iters", type=int, default=1_000_000)
    ap.add_argument("--wimp-bin", type=pathlib.Path, default=None)
    ap.add_argument("--json", type=pathlib.Path, default=None)
    args = ap.parse_args()

    rust = _bench_rust_bin(args.wimp_bin)
    c11 = _bench_c11(args.iters)
    py = _bench_python(args.iters)
    ratio_vs_py = None
    if rust.get("available") and py.get("wimp_py_dns_pps"):
        ratio_vs_py = round(rust["rust_dns_zeroalloc_pps"] / py["wimp_py_dns_pps"], 1)

    report = {
        "host": {"system": platform.system(), "machine": platform.machine(), "python": platform.python_version()},
        "wimp_rust": rust,
        "c11_minimal_dns": c11,
        "python": py,
        "speedup_rust_zeroalloc_vs_python_wimp": ratio_vs_py,
        "external_competitors": _probe_external(),
    }
    text = json.dumps(report, indent=2)
    if args.json:
        args.json.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
