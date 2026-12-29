#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Zero-dependency PEP 427 wheel builder for `wimp-lang` (pure Python + optional native cdylib).

Produces a valid `pip install`-able `.whl` with exact SHA-256 RECORD hashes and `wimp` console entry point.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import pathlib
import platform
import zipfile

DIST_NAME = "wimp_lang"
VERSION = "0.2.0a1"


def _sha256_b64(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _platform_tag() -> str:
    sys_name = platform.system().lower()
    mach = platform.machine().lower()
    if sys_name == "linux":
        arch = "aarch64" if mach in ("arm64", "aarch64") else "x86_64"
        return f"linux_{arch}"
    if sys_name == "windows":
        return "win_amd64"
    if sys_name == "darwin":
        arch = "arm64" if mach in ("arm64", "aarch64") else "x86_64"
        return f"macosx_11_0_{arch}"
    return "any"


def build_wheel(repo: pathlib.Path, out_dir: pathlib.Path, native_lib: pathlib.Path | None) -> pathlib.Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    plat_tag = _platform_tag() if native_lib else "any"
    wheel_name = f"{DIST_NAME}-{VERSION}-py3-none-{plat_tag}.whl"
    wheel_path = out_dir / wheel_name
    dist_info = f"{DIST_NAME}-{VERSION}.dist-info"

    metadata = (
        "Metadata-Version: 2.1\n"
        "Name: wimp-lang\n"
        f"Version: {VERSION}\n"
        "Summary: WIMP (Wire Integrity & Memory-safe Programming) compiler, verifier, and hardened protocol runtime.\n"
        "License: MIT OR Apache-2.0\n"
        "Requires-Python: >=3.11\n"
        "\n"
        "WIMP provides budgeted binary layouts, untrusted-by-default taint checking, non-leaking secrets, and zero-dependency native runtime parsers.\n"
    ).encode("utf-8")

    wheel_txt = (
        "Wheel-Version: 1.0\n"
        "Generator: wimp-build-wheel\n"
        f"Root-Is-Purelib: {'false' if native_lib else 'true'}\n"
        f"Tag: py3-none-{plat_tag}\n"
    ).encode("utf-8")

    entry_points = b"[console_scripts]\nwimp = wimp.cli:main\n"

    records: list[str] = []
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        def add_bytes(arcname: str, data: bytes) -> None:
            zf.writestr(arcname, data)
            records.append(f"{arcname},{_sha256_b64(data)},{len(data)}")

        for py_file in sorted((repo / "wimp").glob("*.py")):
            add_bytes(f"wimp/{py_file.name}", py_file.read_bytes())

        native_py = repo / "wimp-rs/bindings/python/wimp_native.py"
        if native_py.exists():
            add_bytes("wimp/wimp_native.py", native_py.read_bytes())

        if native_lib is not None:
            if not native_lib.exists():
                raise FileNotFoundError(f"native library not found: {native_lib}")
            add_bytes(f"wimp/{native_lib.name}", native_lib.read_bytes())

        add_bytes(f"{dist_info}/METADATA", metadata)
        add_bytes(f"{dist_info}/WHEEL", wheel_txt)
        add_bytes(f"{dist_info}/entry_points.txt", entry_points)

        for lic in ("LICENSE-MIT", "LICENSE-APACHE"):
            lp = repo / lic
            if lp.exists():
                add_bytes(f"{dist_info}/{lic}", lp.read_bytes())

        rec_path = f"{dist_info}/RECORD"
        records.append(f"{rec_path},,")
        zf.writestr(rec_path, ("\n".join(records) + "\n").encode("utf-8"))

    return wheel_path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", type=pathlib.Path, default=None, help="Optional compiled libwimp_runtime shared library")
    ap.add_argument("--out", type=pathlib.Path, default=pathlib.Path("dist_wheel"))
    args = ap.parse_args()
    repo = pathlib.Path(__file__).resolve().parents[1]
    whl = build_wheel(repo, args.out, args.lib)
    print(f"Built wheel: {whl} ({whl.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
