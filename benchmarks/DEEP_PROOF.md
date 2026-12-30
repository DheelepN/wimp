# WIMP v0.3 Extended Deep Proof Report

> **Date:** 2026-12-30 · **Platform:** WSL2 Ubuntu 22.04 (`Linux 5.15.167.4-microsoft-standard-WSL2-x86_64`), Python `3.10.12`, `gcc` C11 `-Wall -Wextra -Werror`, `rustc` (`opt-level=3`, `overflow-checks=true`).  
> **Raw evidence:** [`deep_proof_report.json`](deep_proof_report.json) · [`deep_demos_report.json`](deep_demos_report.json) · [`z3_validators_ext.json`](z3_validators_ext.json) · [`mainstream/proxy_backend_bytes.json`](mainstream/proxy_backend_bytes.json).  
> **Binary SHA-256** (recorded at `deep_proof_suite.py` run): inspect `wimp_bin_sha256` & `runtime_so_sha256` in [`deep_proof_report.json`](deep_proof_report.json).

---

## 1. Summary of Proven Gates

| Gate | Scope | Result | Evidence |
| :--- | :--- | :--- | :--- |
| **Z3 `QF_BV` formal proofs** | **Exhaustive** over all $2^{32}$ IPv4s, $2^{128}$ IPv6s, IPv4/IPv6 CIDR masks, $2^{20}$ UTF-16 surrogate pairs, `u64` counters, C2CPO wire-tag bijection + 14 core kernel proofs | **`23 / 23 UNSAT`** (`9/9` new + `14/14` core) | [`z3_validators_ext.json`](z3_validators_ext.json) · `proofs/validators_ext_z3.py` · `proofs/all_kernels_z3.py` |
| **Native Rust mutation fuzzing** | `fuzz-validators` (`5M`), 24-target core parsers (`1M`), AST/IR compiler (`1M`) | **`7,000,000` execs · `0` panics** (`5M` @ `2.38M–3.55M/s`, `1M` @ `4.50M/s`, `1M` @ `346.7k/s`) | CLI deterministic seeds (`Rng` in `wimp-rs/wimp-cli/src/main.rs`) |
| **Rust↔Python differential fuzz** | `25,000` mutated inputs across `strict_json`, `safe_url`, `public_ip`, `strict_utf8`, `email_addr` (`seed = 0x57494D502026`) | **`0 / 25,000` mismatches** (`100.00%` exact parity) | [`deep_proof_report.json`](deep_proof_report.json) |
| **`StrictJson` vs Python `json.loads`** | 9 smuggling cases (dup keys top/nested/Unicode alias, `NaN`/`Infinity`/`-Infinity`, lone surrogates, `\u0000`) | stdlib silently accepted **`9 / 9`**; WIMP rejected **`9 / 9`** (Rust & Python) | [`deep_proof_report.json`](deep_proof_report.json) |
| **Exhaustive CIDR + IPv6 transition sweep** | 42 IPv4 adjacent boundaries + 20 IPv6 transition/special cases (`::127.0.0.1`, `::ffff:*`, `64:ff9b::*`, `2002:*`, `2001::*`, `100::1`, ULA, link-local, zone ID) | **`62 / 62` exact** (`0` failures) | [`deep_proof_report.json`](deep_proof_report.json) |
| **Exhaustive `StrictUtf8` & `EmailAddr`** | All `256` single bytes + `15` encoding/bidi/BOM attacks; all `128` ASCII bytes in local part + length limits `64/65` & `254/255` | **`271 / 271`** UTF-8 · **`132 / 132`** Email (`0` failures) | [`deep_proof_report.json`](deep_proof_report.json) |
| **C11 ABI memory safety & leak check** | `100,000` calls to `wimp_validate_ext_json` & `wimp_parse_json` + null/invalid UTF-8 contracts (`gcc -std=c11 -O2 -Wall -Wextra -Werror`) | **`ASan + UBSan + LSan` PASS (`0` errors, `0` leaks)** · plain `-O2` RSS delta **`0 KB`** (`1,088 KB → 1,088 KB`) | [`deep_proof_report.json`](deep_proof_report.json) |
| **1-byte streaming & `--strict-eof`** | Every 1-byte split `1..len-1` + exact frame + 1 trailing byte (`--strict-eof`) | `http1 52/52`, `tls 78/78`, `ssh 15/15`, `http2 14/14`, `bgp 18/18`, `mqtt 5/5`, `asn1` exact/trailing — **100%** | [`deep_proof_report.json`](deep_proof_report.json) |
| **Compiler rule-code parity** | 18 cases across `SEC002`/`003`/`004`/`005`/`007`/`010`/`012`/`019`/`024`/`910`/`911`, `sink http\|sql\|fs`, all 5 new validators | **`18 / 18` passed** (`0` mismatches) | [`deep_proof_report.json`](deep_proof_report.json) |
| **C2CPO M2M codec torture *(prototype)*** | `100` epochs round-trip, `20×20` cross-epoch matrix, every byte bit-flipped ×3 masks, every truncation `0..len-1`, integer extremes | **`100/100`** RT · **`100/100`** unique magics · **`380/380`** cross-epoch rej · **`177/177`** bit-flips rej · **`59/59`** truncations rej | [`deep_proof_report.json`](deep_proof_report.json) |
| **Unit, demo & Clippy gates** | `wimp-rs` workspace + Python `tests/` + all `specs/` & `demos/` | **`25/25`** Rust tests · **`1,584/1,584`** Python tests · **`0`** clippy warnings · **`C11 -Werror`** generated OT header + ABI PASS | [`deep_demos_report.json`](deep_demos_report.json) |

---

## 2. Real Bugs Found & Fixed During This Proof Run

Testing aggressively caught **5 real defects** before publication — every one fixed and re-verified:

1. **`wimp/validators_ext.py` `except ValueError:` swallowed `SecError`** (`SecError` subclasses `ValueError`), letting `http://127.0.0.1/` fall through to `Hostname.parse`; `urlsplit().port` also leaked bare `ValueError` and ignored empty trailing `:` ports. Fixed by separating `ipaddress.ip_address` parsing from `SecError` checks.
2. **Rust vs Python IPv6 SSRF denylist gap (`20/25,000` diff mismatches):** Rust's initial denylist accepted non-global/unallocated prefixes like `::fff:127.0.0.1`, `64:ffb::10.0.0.1`, and `200:7f00:1::` while Python rejected them. Switched **both** Rust and Python (plus Z3 proof) to a strict IANA Global Unicast (`2000::/3`) allowlist excluding docs/Teredo/benchmark/ORCHID/6to4.
3. **Rust `SafeUrl` authority delimiter differential (`1/25,000` mismatch on `http://ocalhos?./`):** Rust checked `find('/')` before `find('?')` instead of RFC 3986 `find(['/', '?'])`. Fixed in `validators_ext.rs` → **`0 / 25,000`** mismatches.
4. **`EmailAddr` missed leading `-` option injection** (`-flag@example.com`). Blocked in both Rust and Python.
5. **C2CPO prototype pre-HMAC `frame[:1]` JSON sniffing** caused a false-positive rejection across 100 random epochs when a legitimate binary epoch magic happened to start with `{`, `[`, or `"`. Moved JSON diagnostic check strictly after `hmac.compare_digest` fails.

---

## 3. Drop-In `ctypes` Benchmarks (Single-Call FFI incl. JSON + `wimp_free_buf`)

Source: [`deep_demos_report.json`](deep_demos_report.json) (`20,000` iters/case, WSL2 `x86_64`).

| Case | Python (`µs/op`) | Rust `ctypes` (`µs/op`) | Rust `ops/s` | Speedup |
| :--- | ---: | ---: | ---: | ---: |
| `safe_url_imds_reject` | `30.602` | `2.105` | `475,146.8` | **`14.54×`** |
| `public_ip_valid` | `30.300` | `2.698` | `370,660.4` | **`11.23×`** |
| `safe_url_valid` | `40.817` | `4.116` | `242,925.2` | **`9.92×`** |
| `strict_json_dup_reject` | `12.291` | `2.428` | `411,902.0` | **`5.06×`** |
| `strict_json_valid` | `20.620` | `4.162` | `240,251.7` | **`4.95×`** |
| `email_addr_valid` | `8.496` | `3.053` | `327,580.6` | **`2.78×`** |
| `strict_utf8_bidi_reject` *(honest)* | `1.602` | `1.746` | `572,658.8` | `0.92×` |

All 11 protocol/binary demos via `wimp_parse_json` `ctypes` (`http1`, `tls`, `modbus`, `dnp3`, `mqtt`, `pcap`, `pcapng`, `elf64`, `pe`, `zip`, `asn1`): **`11/11` accepted**, `139,875`–`248,621 ops/s` (`4.02`–`7.15 µs/op`).

---

## 4. Nginx `1.20`/`1.27` & HAProxy `2.4`/`3.1` Raw Backend-Bytes Proof

Source: [`mainstream/proxy_backend_bytes.json`](mainstream/proxy_backend_bytes.json) (loopback-only isolated `dockerd`, raw TCP capture backend).

- **`pipeline_te_cl_desync`:** Both `nginx:1.20-alpine` (known-bad control) and `haproxy:2.4.36` **forwarded `XGET /victim HTTP/1.1` as a second upstream request** (`conn_count: 2`). Both `nginx:1.27-alpine` (`400 Bad Request`, `conn_count: 0`) and `haproxy:3.1.17` (`conn_count: 1`, `XGET /victim` NOT forwarded) blocked the desync.
- **`cl_te_smuggle` & `te_cl_smuggle` on `haproxy:3.1.17`:** HAProxy **stripped `Content-Length`** and forwarded only `transfer-encoding: chunked` (`has_both_cl_te: false`) rather than rejecting with `400 Bad Request` like `nginx:1.27` and WIMP.
- **`dup_cl_same` on `haproxy:3.1.17`:** Collapsed identical `Content-Length: 5` headers into one `content-length: 5` (allowed by RFC 9112 §6.3 bullet 5; rejected strictly by `nginx:1.27` and WIMP).
- **`bare_lf_header` on all 4 proxies:** Normalized bare `\n` to `\r\n` and forwarded `X-Smug: 1` as a valid header (`has_bare_lf: false`, `has_x_smug_header: true`). WIMP rejects bare LF outright.
- **No new CVEs claimed:** `pipeline_chunk_trail_desync` on HAProxy `2.4`/`3.1` cleanly forwarded `GET /smuggled` as a second pipelined HTTP/1.1 request after a valid terminating chunk `0\r\n\r\n` — normal pipelining, not desync.

---

## 5. Honest Limitations (What Is *Not* Proven)

- **DNS rebinding / TOCTOU:** `SafeUrl` validates URL syntax and IP literals only; it does not resolve DNS or pin the socket peer IP at connect time. Single-label intranet hostnames (e.g., `http://redis/`) are currently syntactically valid `Hostname`s.
- **DNP3 CRC & PE DOS stub:** `Dnp3LinkHeader::parse` checks sync/length fields without yet verifying the 16-bit link CRC; `PeCoffHeader::parse` takes the bare `PE\0\0` + 20-byte COFF slice rather than traversing a full DOS `MZ` header.
- **C2CPO M2M prototype:** Demonstrates epoch-rotating wire grammar from one `.wsec` schema; lacks forward secrecy, replay-nonce cache, and constant-time Python guarantees. **Not** peer-reviewed production cryptography.
- **Audit & third-party reproduction status:** `wimp-rs v0.3.0-alpha.1` is an unaudited alpha. **No independent third-party lab has reproduced these runs yet** — clean-VM GitHub Actions runs (`c3ddaf8`: `CI` `52675671806`, `Formal Proofs` `52675671738`, `Spec Audit Gate` `52675671850`, `OpenSSF Scorecard` `52675671773`) and `scripts/reproduce.sh` provide repeatable checks until external reproduction happens. No public `google/oss-fuzz` project is accepted yet (`.clusterfuzzlite/` + `cargo-fuzz` harnesses only).
- **Measured coverage (honest gaps):** Rust `llvm-cov` (`cargo test --locked --offline --workspace`, all 4 test binaries via cargo JSON; [`rust_coverage.txt`](rust_coverage.txt)): **`73.13%` lines / `71.77%` functions / `71.75%` regions** (`parser_api.rs` **`96.47%`**, `typecheck.rs` **`92.99%`**, `protocols.rs` **`89.56%`**, `validators_ext.rs` **`85.07%`**, `wimp-runtime/src/lib.rs` `81.32%`, `lsp.rs` `69.07%`, `wimp-wasm/src/lib.rs` `68.80%`, `pkg.rs` `28.49%`; `wimp-cli/src/main.rs` is `0.00%` without CLI invocations). Python `trace` statement coverage (`python_coverage.json`): **`72.1%`** (`1,767/2,452`, `validators_ext.py` **`89.8%`**, `parser.py` **`85.8%`**; `__init__.py`/`ast.py` execute declarations at import time before `trace`).
- `SEC002` (Rust) vs `SEC004` (Python) for `sink exec` and `SEC002`/`SEC005` for `sink log` differ in numeric label while both reject identically.
