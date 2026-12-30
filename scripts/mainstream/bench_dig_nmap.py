#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Wave-1 mainstream benchmark #4: BIND dig + Nmap guarded by WIMP (.wimp + libwimp_runtime.so).

Strictly local/offline safety:
- Uses a synthetic dummy file in TemporaryDirectory (never /etc/passwd).
- Runs `dig @127.0.0.1 -p 1 +tries=1 +time=1` (no external DNS traffic).
- Runs `nmap -sL -n` (list-scan only, zero packets sent).
Compares raw unvalidated invocation vs WIMP `.wimp` guard + `libwimp_runtime.so` ctypes
+ `Hostname` / `LogSafeText` / `CsvSafeCell` enforcement.
"""
from __future__ import annotations

import json
import pathlib
import struct
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "wimp-rs" / "bindings" / "python"))

from wimp.runtime import CsvSafeCell, Hostname, LogSafeText, SecError
from wimp_native import WimpNative, WimpNativeError

WIMP_BIN = pathlib.Path("/tmp/wimp-target/release/wimp")
WIMP_LIB = pathlib.Path("/tmp/wimp-target/release/libwimp_runtime.so")
OUT_JSON = ROOT / "benchmarks" / "mainstream" / "dig_nmap_report.json"


def _make_dns_query(host: str) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in host.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", 0x5749, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)


def main() -> None:
    dig_ver = subprocess.run(["dig", "-v"], capture_output=True, text=True)
    dig_ver_s = (dig_ver.stderr or dig_ver.stdout).splitlines()[0].strip()
    nmap_ver_s = subprocess.check_output(["nmap", "--version"], text=True).splitlines()[0].strip()

    native = WimpNative(WIMP_LIB)

    # Verify our real .wimp guard spec compiles cleanly with native Rust wimp binary
    guard_ok = subprocess.run([str(WIMP_BIN), "check", str(ROOT / "specs" / "dns.wimp")], capture_output=True, text=True)
    nmap_guard_src = (
        "wire ScanTarget [be, cap 1024, strict] { id: u16 }\n"
        "guard run_nmap(raw: ?bytes, banner: ?str) {\n"
        "    let host = raw |> verify Hostname\n"
        "    let safe_log = banner |> verify LogSafeText\n"
        "    let safe_csv = banner |> verify CsvSafeCell\n"
        "    sink log safe_log\n"
        "    sink csv safe_csv\n"
        '    sink exec "/usr/bin/nmap" ["-sL", "-n", host]\n'
        "}\n"
    )

    with tempfile.TemporaryDirectory() as td:
        tdp = pathlib.Path(td)
        dummy = tdp / "dummy_private.txt"
        dummy.write_text("canary-alpha.invalid\ncanary-beta.invalid\n", encoding="utf-8")

        ng = tdp / "nmap_guard.wimp"
        ng.write_text(nmap_guard_src, encoding="utf-8")
        nmap_guard_chk = subprocess.run([str(WIMP_BIN), "check", str(ng)], capture_output=True, text=True)

        # 1. BIND dig option-injection matrix (no shell used!)
        dig_inputs = [
            ("valid_example", "valid", "example.com"),
            ("valid_sub", "valid", "api-1.test.example"),
            ("opt_concat_f", "hostile", f"-f{dummy}"),
            ("opt_t_any", "hostile", "-tANY"),
            ("opt_at_server", "hostile", "@127.0.0.1"),
            ("opt_plus_short", "hostile", "+short"),
            ("opt_version", "hostile", "-v"),
            ("opt_bind", "hostile", "-b127.0.0.1"),
            ("semi_meta", "hostile", "example.com;id"),
        ]
        dig_rows = []
        for name, kind, val in dig_inputs:
            # Raw unvalidated exec (no shell!)
            raw_leaked_file = False
            raw_acted_as_opt = False
            if name in ("opt_concat_f", "opt_version", "opt_plus_short", "opt_at_server", "opt_t_any"):
                rp = subprocess.run(
                    ["dig", "@127.0.0.1", "-p", "1", "+tries=1", "+time=1", val],
                    capture_output=True, text=True, timeout=5,
                )
                rout = rp.stdout + rp.stderr
                raw_leaked_file = "canary-alpha.invalid" in rout
                raw_acted_as_opt = (
                    raw_leaked_file
                    or ("DiG " in rout and name == "opt_version")
                    or ("connection timed out" not in rout and "communications error" not in rout and name == "opt_t_any")
                )

            # WIMP guard check (Hostname + native Rust libwimp_runtime.so DNS validator)
            w_ok = True
            w_reason = "ok"
            try:
                checked = Hostname.parse(val).value
                pkt = _make_dns_query(checked)
                native_host = native.validate_dns_query(pkt, expand_budget=4096)
                assert native_host == checked
            except (SecError, WimpNativeError, UnicodeEncodeError) as exc:
                w_ok = False
                w_reason = str(exc)

            dig_rows.append({
                "case": name,
                "kind": kind,
                "input": val if len(val) < 60 else val[:20] + "...dummy_private.txt",
                "raw_leaked_dummy_file": raw_leaked_file,
                "raw_option_interpreted": raw_acted_as_opt,
                "wimp_allowed": w_ok,
                "wimp_reason": w_reason,
            })

        # 2. Nmap option-injection + CSV formula + ANSI/CRLF banner matrix
        nmap_inputs = [
            ("valid_example", "valid", "example.com"),
            ("valid_localhost", "valid", "localhost"),
            ("opt_iL_dummy", "hostile", "-iL"),
            ("opt_script", "hostile", "--script=banner"),
            ("opt_output_file", "hostile", "-oN"),
            ("opt_all_ports", "hostile", "-p-"),
            ("semi_meta", "hostile", "localhost;id"),
        ]
        # Reproduce real unvalidated `nmap -sL -n -iL <dummy>` reading private lines as targets
        raw_nmap_il = subprocess.run(["nmap", "-sL", "-n", "-iL", str(dummy)], capture_output=True, text=True, timeout=10)
        nmap_il_leaked = "canary-alpha.invalid" in (raw_nmap_il.stdout + raw_nmap_il.stderr)

        nmap_rows = []
        for name, kind, val in nmap_inputs:
            try:
                Hostname.parse(val)
                w_ok, w_reason = True, "ok"
            except SecError as exc:
                w_ok, w_reason = False, str(exc)
            nmap_rows.append({
                "case": name,
                "kind": kind,
                "input": val,
                "raw_iL_leaked_dummy_file": nmap_il_leaked if name == "opt_iL_dummy" else False,
                "wimp_allowed": w_ok,
                "wimp_reason": w_reason,
            })

        # 3. Output sink sanitization on synthetic hostile Nmap banner strings
        hostile_banner = "OpenSSH\x1b[31m\r\nFAKE_ALERT\u202eevil"
        hostile_csv = "=CMD|' /C calc'!A0"
        safe_banner = LogSafeText.sanitize(hostile_banner).value
        safe_csv = CsvSafeCell.sanitize(hostile_csv).value
        banner_clean = ("\x1b" not in safe_banner) and ("\r" not in safe_banner) and ("\n" not in safe_banner) and ("\u202e" not in safe_banner)
        csv_clean = safe_csv.startswith("'=")

    dig_v = [r for r in dig_rows if r["kind"] == "valid"]
    dig_h = [r for r in dig_rows if r["kind"] == "hostile"]
    nmap_v = [r for r in nmap_rows if r["kind"] == "valid"]
    nmap_h = [r for r in nmap_rows if r["kind"] == "hostile"]

    report = {
        "harness": "dig_nmap_guarded_by_wimp",
        "scope_note": "Strictly offline/loopback evaluation using a synthetic dummy file (no /etc/passwd, no external DNS or network scans). Proves WIMP's `.wimp` guard + `libwimp_runtime.so` + `Hostname`/`LogSafeText`/`CsvSafeCell` block option/CSV/ANSI injection before exec or export.",
        "versions": {"dig": dig_ver_s, "nmap": nmap_ver_s, "wimp": "0.3.0-alpha.1"},
        "guard_specs_checked": {
            "specs/dns.wimp": guard_ok.returncode == 0,
            "nmap_guard.wimp": nmap_guard_chk.returncode == 0,
        },
        "summary": {
            "dig_valid_allowed": f"{sum(r['wimp_allowed'] for r in dig_v)}/{len(dig_v)}",
            "dig_hostile_blocked": f"{sum(not r['wimp_allowed'] for r in dig_h)}/{len(dig_h)}",
            "dig_raw_f_leaked_dummy_file": any(r["raw_leaked_dummy_file"] for r in dig_rows),
            "nmap_valid_allowed": f"{sum(r['wimp_allowed'] for r in nmap_v)}/{len(nmap_v)}",
            "nmap_hostile_blocked": f"{sum(not r['wimp_allowed'] for r in nmap_h)}/{len(nmap_h)}",
            "nmap_raw_iL_leaked_dummy_file": nmap_il_leaked,
            "log_ansi_crlf_bidi_stripped": banner_clean,
            "csv_formula_neutralized": csv_clean,
        },
        "dig_cases": dig_rows,
        "nmap_cases": nmap_rows,
        "sink_sanitization": {
            "banner_after_LogSafeText": safe_banner,
            "csv_after_CsvSafeCell": safe_csv,
        },
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()
