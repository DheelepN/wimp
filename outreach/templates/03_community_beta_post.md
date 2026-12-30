# Show HN / r/rust / r/netsec Scoped "Try to Break It" Post Draft

**Title:** Show HN: Wire Integrity & Memory-safe Programming (WIMP™) – zero-dep Rust runtime + language for hardened protocol parsing (try to break it)

**Body:**
I built **Wire Integrity & Memory-safe Programming (WIMP™)**, an alpha language and zero-dependency Rust runtime (`MIT OR Apache-2.0`) exploring a narrow LangSec question: *what if safe parsing, `untrusted` input handling, and `secret` non-leak rules lived at the language boundary, with a readable Rust/C eject hatch?*

Why avoiding a shell isn't enough: we reproduced `dig -f/tmp/.../priv.txt` (no space!) on live `DiG 9.18.39` — it happily read the local file and emitted its lines as DNS queries. `-q` neutralizes it, and typed `Hostname.parse()` blocks it before `exec()`.

What's in `v0.3.0-alpha.1` (all raw JSON + scripts in repo):
- `30` checked `.wsec`/`.wimp` specs (DNS, HTTP/1.1, TLS ClientHello, PCAP/PCAPNG, Eth/IPv4/UDP/TCP, QUIC, HTTP/2, SSH, SMB2, Modbus, DNP3, ELF/PE/ZIP/ASN.1, MCP HTTP/SQL/FS guards) + `NeedMore` TCP streaming + `--strict-eof`
- `13` validators (incl. `StrictJson`, `SafeUrl` SSRF guard, `StrictUtf8`, `EmailAddr`, `PublicIpAddr`/`IpAddr`/`Cidr`) + zero-dep `vendored/` drop-in guards (`wimp_mcp_guards.py`, `wimp_dns_guard.h`, `wimp_dns_guard.rs`)
- Zero-alloc Rust DNS validator: `52.5M pps` (`19.0 ns`) on AWS `c6i.xlarge` `x86_64` and `50.1M pps` (`20.0 ns`) on Graviton3 `c7g.xlarge` `arm64` (`overflow-checks = true`); reproducible Wave 1 comparisons in `benchmarks/mainstream/WAVE1_MANIFEST.md`
- `23/23` Z3 `QF_BV` proofs `UNSAT`; `1,585/1,585` Python matrix tests; `0/25,000` Rust↔Python diff mismatches; `clippy -D warnings` clean
- `1.10B+` cumulative fuzz execs (AWS `x86_64`+`arm64`, WSL2, Kaggle) + `7M` v0.3 Rust execs, `0` panics; `8` real bugs caught & fixed (3 Wave-0 + 5 v0.3)
- Standalone `wimp triage` PCAP → sanitized NDJSON CLI + Python `ctypes` drop-in (`10/10` exact parity; up to `14.54×` speedup on `safe_url_imds_reject`)

**Explicit non-goals / what's NOT done yet:**
- **No** external security audit yet (that's why I'm posting this!).
- **No** constant-time execution or memory-erasure guarantee.
- **No** public `google/oss-fuzz` project or third-party reproduction yet.
- Note: on the two AWS runners, `clang -fsanitize=address,undefined` failed to link due to omitted `libclang-rt-18-dev` (ASan/UBSan/LSan passed in WSL2: `100k` C11 ABI calls, `0` errors, `0` leaks, `0 KB` RSS delta).

**Break-it challenge (please file GitHub issues, or Private Vulnerability Reporting for anything serious):**
- Try to crash/panic any of the `26` Rust parsers or bypass `ConfinedPath`, `SafeUrl`, `StrictJson`, `LogSafeText`, `CsvSafeCell`, `http1_parse_stream` (RFC 9112 smuggling), or `dns_validate_message_zeroalloc`.
- Tell me where `wimp-core` taint/secret rules have a soundness hole, or where `nom`/`deku`/Spicy/Kaitai/EverParse makes this redundant.

Repo: https://github.com/DheelepN/wimp | Docs & benchmarks: https://dheelepn.github.io/wimp/
