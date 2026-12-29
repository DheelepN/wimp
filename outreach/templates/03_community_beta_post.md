# Show HN / r/rust / r/netsec Scoped "Try to Break It" Post Draft

**Title:** Show HN: Wire Integrity & Memory-safe Programming (WIMP) – zero-dep Rust runtime + language for hardened protocol parsing (try to break it)

**Body:**
I built **Wire Integrity & Memory-safe Programming (WIMP)**, an alpha language and zero-dependency Rust runtime (`MIT OR Apache-2.0`) exploring a narrow LangSec question: *what if safe parsing, `untrusted` input handling, and `secret` non-leak rules lived at the language boundary, with a readable Rust/C eject hatch?* *(Formerly prototyped internally as `seclang`; renamed to avoid confusion with ModSecurity `SecLang`.)*

Why avoiding a shell isn't enough: we reproduced `dig -f/tmp/.../priv.txt` (no space!) on live `DiG 9.18.39` — it happily read the local file and emitted its lines as DNS queries (`flags=0x120, Z=0, AD=1, CD=0`). `-q` neutralizes it, and typed `Hostname.parse()` blocks it before `exec()`.

What's in `v0.2.0-alpha.1` (all raw JSON + scripts in repo):
- 25 checked `.sec` specs (DNS, HTTP/1.1, TLS ClientHello, PCAP/PCAPNG, Eth/IPv4/UDP/TCP, QUIC, HTTP/2, SSH, SMB2, Modbus, DNP3, ELF/PE/ZIP/ASN.1) + `NeedMore` TCP streaming
- Zero-alloc Rust DNS validator: `52.5M pps` (`19.0 ns`) on AWS `c6i.xlarge` `x86_64` and `50.1M pps` (`20.0 ns`) on Graviton3 `c7g.xlarge` `arm64` (`overflow-checks = true`) — honestly **~4.5–4.8× slower** than a minimal `C11 -O3` loop (which skips staged rollback, multi-record looping, trailing-byte checks, and overflow checks)
- `14/14` Z3 SMT proofs `UNSAT`; `1,549/1,549` Python matrix tests; `clippy -D warnings` clean
- `1.10B+` cumulative fuzz execs (24 targets across AWS `x86_64`+`arm64`, WSL2, Kaggle), `0` panics
- Standalone `seclang triage` PCAP → sanitized NDJSON CLI + Python `ctypes` drop-in (`10/10` exact parity; `3` expected strictness diffs vs `dnspython`: `-f/etc/passwd`, `a_b.com`, root `.`)
- 3 real bugs our own tests caught and fixed (`0xba` non-ASCII HTTP line, Latin-1 `0xb3` passing `isdigit()`, CSV leading-space+`\t` bypass)

**Explicit non-goals / what's NOT done yet:**
- **No** external security audit yet (that's why I'm posting this!).
- **No** constant-time execution or memory-erasure guarantee.
- Full AST/codegen parity inside `seclang-rs` is still in progress (Python `v0.1.0a1` holds the full compiler today).
- Note: on the two AWS runners, `clang -fsanitize=address,undefined` failed to link due to omitted `libclang-rt-18-dev` (ASan/UBSan passed locally in WSL2).

**Break-it challenge (please file GitHub issues, or Private Vulnerability Reporting for anything serious):**
- Try to crash/panic any of the 24 Rust parsers or bypass `ConfinedPath`, `LogSafeText`, `CsvSafeCell`, `http1_parse_stream` (RFC 9112 smuggling), or `dns_validate_message_zeroalloc`.
- Tell me where our `seclang-core` taint/secret rules have a soundness hole, or where `nom`/`deku`/Spicy/Kaitai/EverParse makes this redundant.

Repo: `[REPO_URL]` | Docs & benchmarks: `[DOCS_URL]`
