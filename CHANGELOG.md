# Changelog

## 0.2.0-alpha.1 (2026-12-29) — Rebranded to WIMP + Native Rust Runtime & Dual-Arch AWS Verification
- Adopted **WIMP — Wire Integrity & Memory-safe Programming** (renamed off provisional `seclang` to avoid collision with ModSecurity `SecLang`). `PyPI: wimp` and `crates.io: wimp-lang`/`wimp-runtime` verified `404` on 29 Dec 2026. Internal paths (`seclang/`, `seclang-rs/`) remain until the `v0.2.0` package rename.
- Added zero-dependency Rust workspace (`seclang-rs/`: `seclang-core`, `seclang-runtime`, `seclang-cli`) with `overflow-checks = true` in release profile.
- Implemented syntax-directed native checker (`SEC001`–`SEC030`/`SEC900`–`SEC913`), JSON & SARIF 2.1.0 audit emitter, `seclang fmt`, and `seclang triage` hardened PCAP-to-NDJSON CLI (now reports `REJECTED_HOST`, `REJECTED_HTTP`, `REJECTED_TLS`, and `NEED_MORE`).
- Implemented zero-copy Rust parsers for all **25 `.sec` specs**, explicit `NeedMore(Option<usize>)` TCP streaming (HTTP/1.1 & TLS `ClientHello`), stack-512B bitmap DNS parser, and **`dns_validate_message_zeroalloc`** (`52.52M pps` on AWS `c6i.xlarge` `x86_64`, `50.10M pps` on AWS `c7g.xlarge` Graviton3 `aarch64`).
- Verified **`14/14` Z3 SMT proofs `UNSAT`**, `cargo clippy --all-targets -- -D warnings` clean (`rc=0`), `10/10` Python `ctypes` ↔ Rust differential parity (3 expected strictness diffs vs `dnspython`: `-f/etc/passwd`, `a_b.com`, root `.`), and **`1,100,600,000`** cumulative fuzz execs (`0` crashes/panics across AWS `500M`×2 + WSL2 `100M` + Kaggle v5 `600k`).
- Honest caveat recorded: `clang -fsanitize=address,undefined` failed to link on both AWS runners because `--no-install-recommends` omitted `libclang-rt-18-dev` (passed earlier in WSL2).
- Replaced placeholder `LICENSE-APACHE` with verbatim Apache License Version 2.0 text; added `docs/LAUNCH_AND_LICENSE_STRATEGY.md`.

## 0.1.0a1 (2026-12-29) — Provisional Python Alpha
- Built zero-dependency Python compiler pipeline (lexer, recursive-descent parser with AST/token/depth DoS limits, static taint/secret/endianness/packet-budget checker `SEC001`–`SEC030`/`SEC900`–`SEC914`, safe script runner).
- Added JSON & SARIF 2.1.0 audit manifest emitter (`seclang audit`) and auditable Rust/C11/C++17/Python code generators (`seclang build`).
- Added hardened core runtime, 25 `.sec` specs, and `1,549`-test matrix verified on Windows and Linux (Kaggle v5).
- Fixed 3 real bugs caught by testing: HTTP/1.1 non-ASCII request-line `UnicodeDecodeError`, Latin-1 superscript `0xb3` bypassing `str.isdigit()` in `Content-Length`, and `CsvSafeCell` leading-space + `\t` bypass.
- Added GitHub Actions CI, GitHub Pages workflow, `CITATION.cff`, `.zenodo.json`, `GOVERNANCE.md`, `CONTRIBUTING.md`, and `SECURITY.md`.
- Note: Name `seclang` is provisional pending trademark/registry clearance.
