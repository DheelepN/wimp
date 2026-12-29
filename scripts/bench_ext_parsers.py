#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Reproducible external parser comparison: Kaitai Struct 0.11, Zeek Spicy, EverParse 3D.

Compares 12-byte RFC 1035 DNS header parsing (explicitly labeled header-only!)
against WIMP's native Rust `dns_validate_message_zeroalloc` (full QNAME + budget checks).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DNS_PKT = bytes.fromhex("123401200001000000000000076578616d706c6503636f6d0000010001")
DNS_HDR = DNS_PKT[:12]

KSY_SPEC = """\
meta:
  id: dns_hdr
  endian: be
seq:
  - id: id
    type: u2
  - id: flags
    type: u2
  - id: qdcount
    type: u2
  - id: ancount
    type: u2
  - id: nscount
    type: u2
  - id: arcount
    type: u2
"""

SPICY_SPEC = """\
module DnsHdr;

public type Header = unit {
    id:      uint16;
    flags:   uint16;
    qdcount: uint16;
    ancount: uint16;
    nscount: uint16;
    arcount: uint16;
};

public type Stream = unit {
    headers: Header[];
};
"""

EVERPARSE_3D = """\
entrypoint
typedef struct _DnsHdr {
    UINT16BE id;
    UINT16BE flags;
    UINT16BE qdcount;
    UINT16BE ancount;
    UINT16BE nscount;
    UINT16BE arcount;
} DnsHdr;
"""


def bench_kaitai(work: Path) -> dict:
    ksc = shutil.which("kaitai-struct-compiler") or shutil.which("ksc")
    if not ksc:
        return {"available": False, "error": "kaitai-struct-compiler not found"}
    ksy = work / "dns_hdr.ksy"
    ksy.write_text(KSY_SPEC, encoding="utf-8")
    out_dir = work / "kaitai_out"
    out_dir.mkdir(exist_ok=True)
    proc = subprocess.run([ksc, "-t", "python", "--outdir", str(out_dir), str(ksy)], capture_output=True, text=True)
    if proc.returncode != 0:
        return {"available": False, "error": proc.stderr.strip() or proc.stdout.strip()}
    sys.path.insert(0, str(out_dir))
    try:
        from dns_hdr import DnsHdr  # type: ignore
    except Exception as exc:
        return {"available": False, "error": f"import failed: {exc}"}

    # Warmup + sanity check
    for _ in range(5_000):
        obj = DnsHdr.from_bytes(DNS_HDR)
        assert obj.id == 0x1234 and obj.qdcount == 1
    iters = 50_000
    acc = 0
    t0 = time.perf_counter_ns()
    for _ in range(iters):
        obj = DnsHdr.from_bytes(DNS_HDR)
        acc ^= obj.id ^ obj.qdcount
    dt = (time.perf_counter_ns() - t0) / 1e9
    return {
        "available": True,
        "scope": "12B_dns_header_only_python",
        "iters": iters,
        "elapsed_sec": round(dt, 4),
        "pps": round(iters / dt, 1),
        "ns_per_op": round(dt * 1e9 / iters, 1),
        "sink": acc,
    }


def bench_spicy(work: Path) -> dict:
    spicyc = shutil.which("spicyc") or ("/opt/zeek/bin/spicyc" if Path("/opt/zeek/bin/spicyc").exists() else None)
    driver = shutil.which("spicy-driver") or ("/opt/zeek/bin/spicy-driver" if Path("/opt/zeek/bin/spicy-driver").exists() else None)
    if not spicyc or not driver:
        return {"available": False, "error": "spicyc / spicy-driver not found"}
    sp = work / "dns_hdr.spicy"
    sp.write_text(SPICY_SPEC, encoding="utf-8")
    hlto = work / "dns_hdr.hlto"
    comp = subprocess.run([spicyc, "-j", "-o", str(hlto), str(sp)], capture_output=True, text=True)
    if comp.returncode != 0:
        return {"available": False, "error": comp.stderr.strip() or comp.stdout.strip()}

    # Feed 20,000 concatenated 12-byte headers in one process call (amortizes process startup)
    count = 20_000
    blob = DNS_HDR * count
    blob_path = work / "dns_hdrs.bin"
    blob_path.write_bytes(blob)
    # Warmup (1 packet)
    w = subprocess.run([driver, "-p", "DnsHdr::Header", str(hlto)], input=DNS_HDR, capture_output=True)
    if w.returncode != 0:
        return {"available": False, "error": w.stderr.decode("utf-8", "replace").strip()}

    # Measure total runtime (includes small fixed startup noted honestly)
    with blob_path.open("rb") as fh:
        t0 = time.perf_counter_ns()
        r = subprocess.run([driver, "-p", "DnsHdr::Stream", str(hlto)], stdin=fh, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        dt = (time.perf_counter_ns() - t0) / 1e9
    if r.returncode != 0:
        return {"available": False, "error": r.stderr.decode("utf-8", "replace").strip()}
    ver = subprocess.run([spicyc, "--version"], capture_output=True, text=True).stdout.strip().splitlines()[:1]
    return {
        "available": True,
        "version": ver[0] if ver else "unknown",
        "scope": "12B_dns_header_stream_spicy_driver_cli",
        "iters": count,
        "elapsed_sec": round(dt, 4),
        "pps": round(count / dt, 1),
        "ns_per_op": round(dt * 1e9 / count, 1),
        "note": "includes spicy-driver startup amortized over 20,000 concatenated 12B headers",
    }


def find_everparse_3d() -> Path | None:
    env_dir = os.environ.get("EVERPARSE_DIR")
    roots = [Path(env_dir)] if env_dir else []
    roots += [Path.home() / "everparse", Path("/opt/everparse")]
    for root in roots:
        if not root.exists():
            continue
        for cand in [root / "bin" / "3d.exe", root / "3d.exe", root / "bin" / "3d", root / "3d"]:
            if cand.exists():
                return cand
        for match in root.rglob("3d.exe"):
            return match
    return None


def bench_everparse(work: Path) -> dict:
    tool = find_everparse_3d()
    if not tool:
        return {"available": False, "error": "EverParse 3d.exe not found"}
    ep_dir = work / "ep_out"
    ep_dir.mkdir(exist_ok=True)
    spec = ep_dir / "DnsHdr.3d"
    spec.write_text(EVERPARSE_3D, encoding="utf-8")
    gen = subprocess.run([str(tool), "--batch", str(spec)], cwd=str(ep_dir), capture_output=True, text=True)
    c_files = sorted(ep_dir.glob("*.c"))
    if gen.returncode != 0 or not c_files:
        return {
            "available": False,
            "error": f"3d rc={gen.returncode}: {(gen.stderr or gen.stdout).strip()[:400]}",
        }
    driver_c = ep_dir / "bench_ep.c"
    driver_c.write_text(
        """\
#define _POSIX_C_SOURCE 199309L
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include "DnsHdrWrapper.h"

static void err_cb(const char *t, const char *f, const char *r, uint64_t c, uint8_t *ctx, uint64_t pos) {
    (void)t; (void)f; (void)r; (void)c; (void)ctx; (void)pos;
}

int main(void) {
    uint8_t pkt[12] = {0x12,0x34,0x01,0x20,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00};
    const uint64_t iters = 5000000ULL;
    volatile uint64_t sink = 0;
    for (uint64_t i = 0; i < 10000; i++) {
        sink += DnsHdrCheckDnsHdr(pkt, 12, err_cb);
    }
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    uint64_t acc = 0;
    for (uint64_t i = 0; i < iters; i++) {
        uint8_t *p = pkt;
        __asm__ volatile("" : "+r"(p));
        BOOLEAN ok = DnsHdrCheckDnsHdr(p, 12, err_cb);
        acc += ok;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    sink += acc;
    double dt = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) * 1e-9;
    printf("{\\"available\\":true,\\"scope\\":\\"12B_dns_header_only_everparse_c_o3\\",\\"iters\\":%llu,\\"elapsed_sec\\":%.4f,\\"pps\\":%.1f,\\"ns_per_op\\":%.2f,\\"sink\\":%llu}\\n",
           (unsigned long long)iters, dt, iters / dt, dt * 1e9 / iters, (unsigned long long)sink);
    return 0;
}
""",
        encoding="utf-8",
    )
    # Only include DnsHdr*.c (skip any generated *Main.c or existing main)
    lib_c = [str(p) for p in c_files if "Main" not in p.name]
    wrapper_h = ep_dir / "DnsHdrWrapper.h"
    if not wrapper_h.exists():
        return {"available": False, "error": f"DnsHdrWrapper.h missing; generated={[p.name for p in ep_dir.iterdir()]}"}
    hdr_txt = wrapper_h.read_text(encoding="utf-8")
    if "DnsHdrCheckDnsHdr(" not in hdr_txt:
        return {"available": False, "error": f"unexpected wrapper signature in DnsHdrWrapper.h: {hdr_txt[:300]}"}
    # Adapt if generated prototype takes different arg count (check via gcc)
    out_bin = ep_dir / "bench_ep"
    cc = subprocess.run(
        ["gcc", "-O3", f"-I{ep_dir}", *lib_c, str(driver_c), "-o", str(out_bin)],
        capture_output=True,
        text=True,
    )
    if cc.returncode != 0:
        return {"available": False, "error": f"gcc failed: {cc.stderr.strip()[:400]}", "wrapper_sig": hdr_txt[:300]}
    run = subprocess.run([str(out_bin)], capture_output=True, text=True)
    if run.returncode != 0:
        return {"available": False, "error": run.stderr.strip()[:300]}
    return json.loads(run.stdout.strip())


def main() -> int:
    out_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("ext_parsers_report.json")
    with tempfile.TemporaryDirectory(prefix="wimp_ext_") as td:
        work = Path(td)
        report = {
            "kaitai_struct": bench_kaitai(work),
            "zeek_spicy": bench_spicy(work),
            "everparse_3d": bench_everparse(work),
            "note": "All 3 benchmarks validate the 12-byte RFC 1035 DNS header only. Compare honestly against wimp_dns_zeroalloc (full QNAME + compression-pointer + label-boundary + expansion-budget + trailing-byte check) and nom/deku (12B header-only) in bench_ext_report.json.",
        }
    text = json.dumps(report, indent=2)
    out_path.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
