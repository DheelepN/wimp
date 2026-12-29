# WIMP — Wire Integrity & Memory-safe Programming (`v0.2.0-alpha.1` Rust runtime/core · `v0.1.0a1` Python)

> **Name & package note:** **WIMP** stands for **Wire Integrity & Memory-safe Programming** *(renamed from the earlier provisional working name `seclang` to avoid confusion with ModSecurity's `SecLang` WAF rule language; raw benchmark files in `benchmarks/` retain original internal `seclang` run identifiers unaltered).*  
> Registry status (checked 29 Dec 2026): `PyPI: wimp` (`404`), `crates.io: wimp-lang` & `wimp-runtime` (`404`; bare `wimp` is a dormant 2022 pointer crate). Internal module/directory paths (`seclang/`, `seclang-rs/`) are scheduled to be renamed before the `v0.2.0` public tag.

Dual-licensed under **`MIT OR Apache-2.0`**.

## Verified AWS Dual-Architecture Burst (29 Dec 2026)
Raw reports: [`benchmarks/aws_burst/summary.json`](benchmarks/aws_burst/summary.json), [`report_x86_64_c6i_xlarge.json`](benchmarks/aws_burst/report_x86_64_c6i_xlarge.json), [`report_arm64_c7g_xlarge.json`](benchmarks/aws_burst/report_arm64_c7g_xlarge.json).  
Environments: `c6i.xlarge` (Xeon Platinum 8375C @ 2.90GHz, `x86_64`) & `c7g.xlarge` (AWS Graviton3 Neoverse-V1 @ 2.6GHz, `aarch64`), Ubuntu 24.04 (`Linux 7.0.0-1021-aws`), `rustc 1.101.0` (`overflow-checks = true`), `gcc 13.3.0`, `Z3 4.8.12`, `DiG 9.18.39`. All temporary AWS resources terminated/deleted and verified gone (`404`/`NotFound`).

- **Cumulative fuzzing (0 crashes / 0 panics):** **`1,100,600,000` executions** across AWS `x86_64` (`500M`, `52.548 s`, `9.52M/s`), AWS `aarch64` (`500M`, `36.527 s`, `13.69M/s`), WSL2 (`100M`), and Kaggle v5 (`600k`).
- **Native Rust gates (both arches):** `cargo test --release` (`core 2/2`, `runtime 5/5`), `cargo clippy --all-targets -- -D warnings` (`rc=0`), `25/25` `.sec` specs checked, `14/14` Z3 SMT proofs `UNSAT`, `1,549/1,549` Python matrix tests OK, Linux symlink escape blocked, `seclang triage` reports both `REJECTED_HOST` and `REJECTED_HTTP`, Python `ctypes` ↔ Rust `10/10` exact parity (`dnspython` showed `3` expected strictness differences: `-f/etc/passwd`, `a_b.com`, root `.`).
- **Native Rust throughput (`overflow-checks = true`):**
  - `dns_validate_message_zeroalloc` (`5M` iters): **`52.52M pps` (`19.04 ns`)** `x86_64` / **`50.10M pps` (`19.96 ns`)** `arm64` (vs full-validation `C11 -O3`: `250.26M pps` / `227.51M pps`, ~4.5–4.8× gap).
  - `DnsMessage::parse` (stack-512B bitmap): `13.02M pps` `x86_64` / `11.49M pps` `arm64`.
  - `http1_parse_stream`: `3.79M pps` `x86_64` / `3.89M pps` `arm64`.
  - `tls_parse_stream` + SNI: `5.93M pps` `x86_64` / `5.31M pps` `arm64`.
  - `LinearRegex` `(a+)+` `n=500`: `18.7 µs` `x86_64` / `24.9 µs` `arm64`; compression bomb (`2,143 B`) rejected in `63.3 µs` / `61.7 µs`.
- **Honest AWS failure noted:** `rustc --crate-type=cdylib` passed (`rc=0`) on both arches, but `clang -fsanitize=address,undefined` failed to link (`rc=1`) because `--no-install-recommends` omitted `libclang-rt-18-dev` (`ASan/UBSan` passed earlier in WSL2; CI workflow updated to install `libclang-rt-dev`).

## Verified Evidence (Kaggle v5, 29 Dec 2026)
Raw report: [`benchmarks/kaggle_v5_report.json`](benchmarks/kaggle_v5_report.json)  
Environment: `Linux-6.18.67+-x86_64-with-glibc2.39`, `Intel(R) Xeon(R) CPU @ 2.20GHz` (4 vCPUs), Python `3.13.18`, `gcc 13.3.0`, `DiG 9.18.39-0ubuntu0.24.04.8-Ubuntu`.

- **Unit & exhaustive edge-case matrix:** `1,549 / 1,549` passed (`0` failures, `0` errors) on both Windows (Python 3.13.5) and Linux (Python 3.13.18).
- **Parser mutation fuzzing:** `500,000` iterations across `11` targets in `14.717 s` (`33,975.2/s`), **`0` crashes**.
- **Compiler fuzzing:** `100,000` random token programs in `7.271 s`, **`0` crashes**.
- **Linux symlink-escape test (`ConfinedPath.open_beneath`):** legitimate open succeeded; direct file symlink and directory symlink escapes to `/etc/passwd` blocked.
- **Strict C11 & C++17 header checks (`-Wall -Wextra -Werror`):** both passed (`rc=0`, zero warnings).
- **Compression bomb (`2,143` B wire → `expand_budget=4096`):** cleanly rejected (`"message expansion budget exceeded"`), peak `tracemalloc` `38,956` bytes.
- **ReDoS (`LinearRegex` vs Python `re`, `"(a+)+"` vs `"a"*n + "!"`):** at `n=24`, Python `re` took `1,043.029 ms` vs `0.072 ms` (`~14,487×` faster); at `n=500`, `LinearRegex` took `0.843 ms`.
- **Honest throughput comparison (median of 5 trials after 3 warmups):** `seclang` DNS `111,058.7 pps` (`9.004 µs/op`) vs minimal unvalidated Python `struct` `1,803,340.7 pps` (`0.555 µs/op`); HTTP/1.1 `76,441.9 pps`; TLS+SNI `117,324.4 pps`. *(Note: the C11 `-O3` baseline snippet in Kaggle v5 returned `available: false` and is left unmeasured rather than guessed.)*
- **Live `dig` Appendix A.1 verification:** confirmed `concat_f` (`-f/tmp/.../priv.txt`, no space) leaks file lines as queries (`flags=0x120`, `Z=0`, `AD=1`, `CD=0`) and `-q` neutralizes it.
- **3 real bugs caught and fixed by testing:** HTTP/1.1 non-ASCII request-line `UnicodeDecodeError`, Latin-1 superscript `0xb3` passing `str.isdigit()` in `Content-Length`, and `CsvSafeCell` leading-space + `\t` bypass.

## Honest non-goals in v0.1
- Python-hosted reference compiler alongside `seclang-rs v0.2.0-alpha.1` (full AST/codegen parity in Rust is in progress).
- No constant-time execution or memory-erasure guarantee.
- No independent external security audit yet.

## What's included
- **Native Rust workspace (`seclang-rs/`):** zero-dependency `seclang-core` (lexer, syntax-directed checker, JSON/SARIF emitter), `seclang-runtime` (25-spec zero-copy parsers, `NeedMore` TCP streaming, stack-512B & zero-alloc DNS validators, `LinearRegex`, panic-safe C ABI), `seclang-cli` (`check`, `audit`, `fmt`, `triage`, `bench`, `fuzz`), and Python `ctypes` drop-in (`seclang-rs/bindings/python/seclang_native.py`).
- **Python compiler pipeline (`seclang/`):** Lexer (`\xHH` escapes, size/token limits), recursive-descent parser (AST depth/node limits), static type/taint/secret/endianness/packet-budget checker (`SEC001`–`SEC030`/`SEC900`–`SEC914`), safe script runner (`seclang run`).
- **Audit manifest (`seclang audit --format json|sarif`):** Deterministic JSON and SARIF 2.1.0 inventory of `reveal()`, `unsafe`, `exec`, `fs`, `net`, `ffi`, and `packet` budgets/modes.
- **Codegen (`seclang build --target rust|c-header|python`):** Readable standalone Rust (`Secret<T>`, `Hostname`, `dns_parse_name`, `catch_unwind` FFI, `seclang_free_buf`), C11/C++17 header, and drop-in Python wrapper rejecting mutable `bytearray`.
- **25 `.sec` specs (`specs/`):** `arp`, `asn1_der`, `bgp`, `demo`, `dhcp`, `dnp3`, `dns`, `elf64`, `eth_ipv4_udp_tcp`, `http1`, `http2`, `icmp`, `ipv6`, `modbus_tcp`, `mqtt`, `ntp`, `pcap`, `pcapng_epb`, `pe_coff`, `quic`, `smb2`, `ssh`, `syslog_soc`, `tls_client_hello`, `zip_local`.
- **Release, license & launch pack (ready locally, not pushed publicly yet):** verbatim `LICENSE-MIT` + `LICENSE-APACHE` (`MIT OR Apache-2.0`, DCO), [`docs/LAUNCH_AND_LICENSE_STRATEGY.md`](docs/LAUNCH_AND_LICENSE_STRATEGY.md), `.github/workflows/ci.yml`, `.github/workflows/pages.yml`, `docs/` (GitHub Pages site), `CITATION.cff`, `.zenodo.json`, `GOVERNANCE.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `SECURITY.md`.

## Quickstart
```bash
python -m unittest discover -s tests -q
python -m seclang.cli spec-list
python -m seclang.cli check specs/dns.sec
python -m seclang.cli audit specs/dns.sec --format sarif
python -m seclang.cli build specs/dns.sec --target rust -o dist_rust
python -m seclang.cli run specs/demo.sec
```
