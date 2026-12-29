# SPDX-License-Identifier: MIT OR Apache-2.0
"""Command-line interface for wimp v0.1."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .codegen import emit_c_header, emit_python_wrapper, emit_rust, write_artifacts
from .diagnostics import CompileError
from .interpreter import run_main
from .parser import parse
from .runtime import SPEC_REGISTRY
from .typecheck import check_program


def _load(path_str: str) -> tuple[str, str]:
    p = Path(path_str)
    return p.read_text(encoding="utf-8"), str(p)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wimp", description="wimp v0.1 (provisional working name)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_check = sub.add_parser("check", help="lex, parse, and statically check a .wimp or .wsec file")
    p_check.add_argument("file")

    p_audit = sub.add_parser("audit", help="emit audit manifest (JSON or SARIF 2.1.0)")
    p_audit.add_argument("file")
    p_audit.add_argument("--format", choices=["json", "sarif"], default="json")

    p_build = sub.add_parser("build", help="generate Rust crate, C header, or Python wrapper")
    p_build.add_argument("file")
    p_build.add_argument("--target", choices=["rust", "c-header", "python"], default="rust")
    p_build.add_argument("-o", "--out", default="dist")
    p_build.add_argument("--offline", action="store_true", help="enforce offline/no-network deterministic build")

    p_run = sub.add_parser("run", help="typecheck and run fn main() in safe script mode")
    p_run.add_argument("file")

    sub.add_parser("spec-list", help="list built-in hardened core specs")

    args = ap.parse_args(argv)

    if args.cmd == "spec-list":
        print(json.dumps(SPEC_REGISTRY, indent=2, sort_keys=True))
        return 0

    try:
        src, fname = _load(args.file)
        prog = parse(src, fname)
        res = check_program(prog)
    except CompileError as e:
        print(str(e), file=sys.stderr)
        return 1

    for d in res.diagnostics:
        print(d.format(), file=sys.stderr)
    if not res.ok:
        return 1

    if args.cmd == "check":
        print(f"OK: {fname} ({len(prog.packets)} packets, {len(prog.structs)} structs, {len(prog.functions)} functions)")
        return 0

    if args.cmd == "audit":
        payload = res.audit_manifest(fname) if args.format == "json" else res.to_sarif(fname)
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0

    if args.cmd == "build":
        if args.target == "rust":
            files = emit_rust(prog, res)
        elif args.target == "c-header":
            files = emit_c_header(prog, res)
        else:
            files = emit_python_wrapper(prog, res)
        written = write_artifacts(args.out, files)
        for wp in written:
            print(f"wrote {wp}")
        return 0

    if args.cmd == "run":
        _val, lines = run_main(prog, env_vars=dict(os.environ))
        for ln in lines:
            print(ln)
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
