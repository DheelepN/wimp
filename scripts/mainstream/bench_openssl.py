#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Wave-1 mainstream benchmark #5: OpenSSL (asn1parse) + TLS ClientHello vs WIMP.

Tests valid & malformed/non-canonical ASN.1 DER TLVs against real `openssl asn1parse`
and WIMP `parse asn1`, plus valid, 1-byte-fragmented, duplicate-extension, and truncated
TLS ClientHello messages via WIMP `parse tls` / `libwimp_runtime.so` streaming.
"""
from __future__ import annotations

import json
import pathlib
import struct
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
WIMP_BIN = pathlib.Path("/tmp/wimp-target/release/wimp")
OUT_JSON = ROOT / "benchmarks" / "mainstream" / "openssl_report.json"


def _wimp_parse(proto: str, raw: bytes) -> tuple[bool, str]:
    p = subprocess.run([str(WIMP_BIN), "parse", proto, "hex:" + raw.hex()], capture_output=True, text=True)
    return p.returncode == 0, (p.stdout + p.stderr).strip()[:140]


def _tls_ch(exts: list[tuple[int, bytes]]) -> bytes:
    inner = b"".join(struct.pack("!HH", t, len(v)) + v for t, v in exts)
    body = struct.pack("!H", 0x0303) + b"\xaa" * 32 + b"\x00" + struct.pack("!HH", 2, 0x1301) + b"\x01\x00" + struct.pack("!H", len(inner)) + inner
    hs = bytes([1, (len(body) >> 16) & 0xFF, (len(body) >> 8) & 0xFF, len(body) & 0xFF]) + body
    return struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs


def main() -> None:
    ossl_ver = subprocess.check_output(["openssl", "version"], text=True).strip()

    asn1_cases = [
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

    asn1_rows = []
    with tempfile.TemporaryDirectory() as td:
        tdp = pathlib.Path(td)
        for name, kind, raw in asn1_cases:
            fp = tdp / f"{name}.der"
            fp.write_bytes(raw)
            op = subprocess.run(["openssl", "asn1parse", "-inform", "DER", "-in", str(fp)], capture_output=True, text=True)
            o_text = (op.stdout + op.stderr).strip()
            o_ok = (op.returncode == 0) and ("error" not in o_text.lower())
            w_ok, w_msg = _wimp_parse("asn1", raw)
            w_consumed = None
            if w_ok:
                try:
                    w_consumed = json.loads(w_msg).get("consumed")
                except Exception:
                    pass
            w_exact = w_ok and (w_consumed == len(raw))
            asn1_rows.append({
                "case": name,
                "kind": kind,
                "raw_len": len(raw),
                "openssl_accepted": o_ok,
                "openssl_excerpt": o_text[:120],
                "wimp_accepted_exact": w_exact,
                "wimp_consumed": w_consumed,
                "wimp_msg": w_msg,
            })

    sni_ext = struct.pack("!H", 14) + b"\x00" + struct.pack("!H", 11) + b"example.com"
    tls_valid = _tls_ch([(0x0000, sni_ext)])
    tls_cases = [
        ("tls_valid_sni", "valid", tls_valid),
        ("tls_dup_sni_extension", "adversarial", _tls_ch([(0x0000, sni_ext), (0x0000, sni_ext)])),
        ("tls_truncated_4b", "adversarial", tls_valid[:-4]),
        ("tls_trailing_byte", "adversarial", tls_valid + b"\x00"),
    ]
    tls_rows = []
    for name, kind, raw in tls_cases:
        w_ok, w_msg = _wimp_parse("tls", raw)
        w_status = "rejected"
        if w_ok:
            if '"status":"need_more"' in w_msg:
                w_status = "need_more"
            else:
                try:
                    consumed = json.loads(w_msg).get("consumed")
                    w_status = "ok" if consumed == len(raw) else "ok_with_trailing"
                except Exception:
                    w_status = "ok"
        tls_rows.append({"case": name, "kind": kind, "raw_len": len(raw), "wimp_status": w_status, "wimp_msg": w_msg})

    # Real 1-byte streaming NeedMore progression check on valid ClientHello
    need_more_steps = 0
    for cut in range(1, len(tls_valid)):
        ok, msg = _wimp_parse("tls", tls_valid[:cut])
        if ok and '"status":"need_more"' in msg:
            need_more_steps += 1

    av = [r for r in asn1_rows if r["kind"] == "valid"]
    aa = [r for r in asn1_rows if r["kind"] == "adversarial"]
    tv = [r for r in tls_rows if r["kind"] == "valid"]
    ta = [r for r in tls_rows if r["kind"] == "adversarial"]
    report = {
        "harness": "openssl_asn1_and_tls_vs_wimp",
        "scope_note": "WIMP `asn1` validates single DER TLV framing/canonical length rules (not recursive X.509 certificate semantic checks); `tls` validates ClientHello record/handshake framing, SNI, and NeedMore streaming (no cryptographic handshake).",
        "versions": {"openssl": ossl_ver, "wimp": "0.3.0-alpha.1"},
        "summary": {
            "asn1_valid_openssl": f"{sum(r['openssl_accepted'] for r in av)}/{len(av)}",
            "asn1_valid_wimp": f"{sum(r['wimp_accepted_exact'] for r in av)}/{len(av)}",
            "asn1_adversarial_rejected_openssl": f"{sum(not r['openssl_accepted'] for r in aa)}/{len(aa)}",
            "asn1_adversarial_rejected_wimp_exact": f"{sum(not r['wimp_accepted_exact'] for r in aa)}/{len(aa)}",
            "tls_valid_wimp": f"{sum(r['wimp_status'] == 'ok' for r in tv)}/{len(tv)}",
            "tls_adversarial_rejected_wimp": f"{sum(r['wimp_status'] == 'rejected' for r in ta)}/{len(ta)}",
            "tls_adversarial_need_more": sum(r["wimp_status"] == "need_more" for r in ta),
            "tls_adversarial_trailing_unconsumed": sum(r["wimp_status"] == "ok_with_trailing" for r in ta),
            "tls_1byte_need_more_steps": f"{need_more_steps}/{len(tls_valid) - 1}",
        },
        "asn1_cases": asn1_rows,
        "tls_cases": tls_rows,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()
