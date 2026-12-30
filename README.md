<p align="center">
  <img src="docs/assets/wimp-banner.svg" alt="WIMP™ — Wire Integrity &amp; Memory-safe Programming" width="100%" />
</p>

<h3 align="center">
  Strict boundary safety where mainstream tools stay permissive — or can't protect themselves.
</h3>

<p align="center">
  <a href="https://github.com/DheelepN/wimp/actions/workflows/ci.yml"><img src="https://github.com/DheelepN/wimp/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/DheelepN/wimp/actions/workflows/scorecard.yml"><img src="https://github.com/DheelepN/wimp/actions/workflows/scorecard.yml/badge.svg" alt="OpenSSF Scorecard" /></a>
  <a href="https://www.bestpractices.dev/projects/19014"><img src="https://www.bestpractices.dev/projects/19014/badge" alt="OpenSSF Best Practices" /></a>
  <a href="https://github.com/DheelepN/wimp/actions/workflows/codeql.yml"><img src="https://github.com/DheelepN/wimp/actions/workflows/codeql.yml/badge.svg" alt="CodeQL SAST" /></a>
  <a href="https://github.com/DheelepN/wimp/actions/workflows/pages.yml"><img src="https://github.com/DheelepN/wimp/actions/workflows/pages.yml/badge.svg" alt="GitHub Pages" /></a>
  <a href="https://github.com/DheelepN/wimp/releases"><img src="https://img.shields.io/github/v/release/DheelepN/wimp?include_prereleases&amp;style=flat&amp;color=52e0a5&amp;label=release" alt="Release" /></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-38bdf8?style=flat" alt="License: MIT OR Apache-2.0" /></a>
</p>

<p align="center">
  <a href="benchmarks/DEEP_PROOF.md"><img src="https://img.shields.io/badge/bugs%20caught%20%26%20fixed-8-52e0a5?style=flat-square" alt="8 real bugs caught and fixed" /></a>
  <a href="benchmarks/DEEP_PROOF.md"><img src="https://img.shields.io/badge/Z3%20SMT-23%2F23%20UNSAT-38bdf8?style=flat-square" alt="23/23 Z3 proofs" /></a>
  <a href="https://github.com/DheelepN/wimp/actions/workflows/formal-proofs.yml"><img src="https://img.shields.io/badge/Kani-5%2F5%20verified-52e0a5?style=flat-square" alt="Kani proofs" /></a>
  <a href="#protocol-specs"><img src="https://img.shields.io/badge/specs-30%20.wimp%2F.wsec-b7d7ff?style=flat-square" alt="30 .wimp/.wsec specs" /></a>
  <a href="wimp-rs/Cargo.toml"><img src="https://img.shields.io/badge/Rust%20deps-0%20crates-52e0a5?style=flat-square" alt="Zero external Rust crates" /></a>
  <a href="tests/"><img src="https://img.shields.io/badge/Python%20matrix-1%2C585%2F1%2C585-52e0a5?style=flat-square" alt="Python matrix tests" /></a>
</p>

<p align="center">
  <a href="https://dheelepn.github.io/wimp/"><strong>Docs</strong></a> ·
  <a href="docs/COOKBOOK_REPLACE_ONE_PARSER.md">Cookbook</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="LEVEL5_ROADMAP.md">Roadmap</a> ·
  <a href="docs/FUTURE_EXPANSION.md">Expansion Plan</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="GOVERNANCE.md">Governance</a> ·
  <a href="TRADEMARK.md">Trademark</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="https://github.com/DheelepN/wimp/releases">Releases</a>
</p>

---

> [!NOTE]
> **Name, status & maturity:** **WIMP** stands for **Wire Integrity & Memory-safe Programming** *(renamed from provisional `seclang` on 29 Dec 2026 to avoid confusion with ModSecurity's `SecLang` WAF rule language; raw reports in `benchmarks/` retain original internal run identifiers unaltered).*  
> Registry check (29 Dec 2026): `PyPI: wimp` (`404`), `crates.io: wimp-lang` & `wimp-runtime` (`404`; bare `wimp` is a dormant 2022 crate). All internal crates, directories, CLI binary (`wimp`), Python package (`wimp-lang`), C ABI (`wimp_*`), and specs (`.wimp`/`.wsec` — zero `.sec` files remain) are now renamed off `seclang`. Current maturity is **`~Level 4.4` public alpha** — see [`LEVEL5_ROADMAP.md`](LEVEL5_ROADMAP.md) for remaining external/ecosystem gates before Level 5.

## Verify in 5 Minutes (Zero External Rust Dependencies)

```bash
git clone https://github.com/DheelepN/wimp.git && cd wimp
cargo test --locked --offline --manifest-path wimp-rs/Cargo.toml --release --workspace
make wave1-quick    # runs dig/nmap & openssl Wave 1 checks if installed (or: make wave1-docker / make wave1-proxy)
```

---

## At a Glance

| Metric | Verified Result | Source |
| :--- | :--- | :--- |
| **Coverage & bugs found** | Rust **`47.3%`** lines (`validators_ext.rs` **`87.7%`**) · Python **`72.1%`** stmts (`validators_ext.py` **`89.8%`**) · **`8` real bugs caught & fixed** · `0` open panics | [`benchmarks/rust_coverage.txt`](benchmarks/rust_coverage.txt) · [`benchmarks/python_coverage.json`](benchmarks/python_coverage.json) |
| **Zero-alloc Rust DNS** | **`68.92M pps`** CI (`ubuntu-latest`) · **`52.52M pps`** AWS `x86_64` · **`50.10M pps`** AWS `ARM64` | [`benchmarks/ext_parsers_report.json`](benchmarks/ext_parsers_report.json) · [`aws_burst/summary.json`](benchmarks/aws_burst/summary.json) |
| **Bounded formal proofs** | **`23 / 23`** Z3 `QF_BV` SMT proofs **`UNSAT`** (`14` core + `9` extended incl. all $2^{32}$ IPv4, $2^{128}$ IPv6 & CIDR masks) | [`proofs/all_kernels_z3.py`](proofs/all_kernels_z3.py) · [`proofs/validators_ext_z3.py`](proofs/validators_ext_z3.py) |
| **Tests & specs** | **`1,585 / 1,585`** Python tests · **`30 / 30`** Rust tests · **`30 / 30`** specs + **`5`** demo specs · **`0`** clippy warnings | Linux, Windows, AWS `x86_64` & `ARM64`, `rustc 1.101.0` |

---

## Why WIMP™? *Not a replacement for Nginx — protection for the gaps tools leave open.*

> [!IMPORTANT]
> **Upfront honesty:** **WIMP™ is NOT a replacement for latest standalone `Nginx 1.27.5` or `HAProxy 3.1.17`** — both blocked our `pipeline_te_cl_desync` probe on their own. WIMP™ exists for the **5 real boundaries** where mainstream tools stay permissive, disagree across layers, or can't be embedded:
> 1. **Wrapping CLI tools (`dig`, `Nmap`):** Even current `DiG 9.18.39` & `Nmap 7.80` leaked local file lines via `-f`/`-iL` (no shell). WIMP™ sitting in front blocked **`7/7` (`dig`)** & **`5/5` (`nmap`)** before exec.
> 2. **App, API & AI-agent/MCP boundaries:** Python's own `json.loads` silently accepted **`9/9`** duplicate-key/`NaN`/surrogate tricks WIMP™ rejected — and WIMP™'s zero-dep `ctypes` drop-in ran SSRF/IP/JSON checks **`2.8×–14.5×` faster** (`0` leaks, `0 KB` RSS delta).
> 3. **Cross-layer proxy disagreement:** Even latest `Nginx 1.27.5` and `HAProxy 3.1.17` disagree on the same requests (`Nginx` rejects `cl_te`/`te_cl`/`dup_cl_same`, `HAProxy` rewrites them; both rewrite bare `\n`→`\r\n` and forward `X-Smug: 1`). WIMP™ rejects ambiguous input instead of guessing.
> 4. **IDS, packet & DER blind spots:** Default `Suricata 8.0.9` flagged `3/10`, latest `Zeek 9.0.2` flagged `5/10`, `tshark 3.6.2` flagged `2/12`, `OpenSSL 3.3.7` accepted `2/6` non-DER inputs. WIMP™ caught **`9/10`**, **`11/12`**, and **`6/6`**.
> 5. **Legacy LTS & tiny embedded targets:** `Nginx 1.20` and `HAProxy 2.4.36` still forwarded `XGET /victim` — and you cannot embed Nginx inside a `360 KB` browser/edge Wasm check or a C11 OT/ICS Modbus gateway.

Verified live on Kaggle (`DiG 9.18.39-0ubuntu0.24.04.8-Ubuntu`): passing an unvalidated argument starting with `-f` (even concatenated with no space, `-f/tmp/.../priv.txt`) directly to `dig` without a shell caused `dig` to read the local file and emit its lines (`line-one-private.test`, `line-two-private.test`) as DNS queries (`flags=0x120`, `Z=0`, `AD=1`, `CD=0`). Passing `-q` treated the exact same string as a literal query name.

WIMP makes every external byte slice start `?T` (untrusted), requires typed budgeted `wire [...]` parsers and `|> verify` validators before reaching `sink exec|log|print|csv`, and isolates `!T` (secret) values behind audited `unseal ... because "..."` expressions. See [`docs/GRAMMAR.ebnf`](docs/GRAMMAR.ebnf).

```rust
// specs/dns.wimp — unified v0.3 WIMP syntax
guard lookup(msg: ?bytes) -> Result<Output, Error> {
    let query = msg |> parse DnsMessage                // budgeted RFC 1035/6895 parse (cap 4096)
    let host = query.name |> verify Hostname           // blocks `-f`/`@`/`+` option injection & mid-label spoofs
    let safe_id = query.header.id |> verify LogSafeText
    sink log query.header.id                           // scalar u16 auto-lifts safely
    sink log safe_id
    sink exec "/usr/bin/dig" ["-q", host, "-t", "A"]
}
```

```rust
// specs/demo.wimp — secret hygiene, log injection & CSV formula neutralization
guard main() {
    let host = "example.com" |> verify Hostname
    let note = "safe-banner\x1b[31m\r\ninjected" |> verify LogSafeText
    let cell = "=CMD|' /C calc'!A0" |> verify CsvSafeCell
    let key: !bytes = env.secret("DEMO_API_KEY")
    let _revealed = unseal key because "demo outbound auth header"
    sink log note
    sink print host
    sink print cell
}
```

### How It Fits Together

```mermaid
flowchart LR
    A["Untrusted Bytes / .wsec/.wimp Spec"] --> B["Static Checker (taint · secret · endian · budget)"]
    B --> C["Z3 SMT Bounds (23/23 UNSAT)"]
    B --> D["SARIF 2.1.0 & JSON Audit Manifest"]
    B --> E["Zero-Dep Rust Runtime (wimp-rs)"]
    E --> F["Streaming NeedMore & LinearRegex"]
    E --> G["Rust · C11/C++17 ABI · Python ctypes"]
```

---

## Core Design Pillars

| Pillar | What WIMP Enforces |
| :--- | :--- |
| **Bidirectional Budgeted Layouts** | Every `wire` spec declares `strict`, `canonical_build`, or `raw_preserving`, `be`/`le` endianness, and `cap N` budgets (`DnsName` pointer bounds, `cap 4096`). |
| **Untrusted-by-Default Taint** | External `?T` inputs cannot flow directly into `sink exec\|log\|print\|csv` without passing `\|> verify` (`Hostname`, `LogSafeText`, `CsvSafeCell`, `ConfinedPath`). |
| **Non-Leaking `!T` Secrets** | Compile-time checks block `!T` secret values from sinks and accidental leaks; every `unseal x because "..."` records a mandatory reason in deterministic JSON and SARIF 2.1.0 manifests. |
| **Streaming `NeedMore` TCP** | Explicit continuation state machine verified against HTTP/1.1 and TLS ClientHello inputs fragmented across 1-byte boundaries. |
| **Linear-Time Regex** | Built-in `LinearRegex` avoids catastrophic backtracking (`(a+)+` on `n=500` completes in `18.7 µs` on `x86_64`, `24.9 µs` on `ARM64`). |
| **Zero Lock-In Eject Hatch** | Emits readable standalone Rust (`Secret<T>`, `catch_unwind` FFI, `wimp_free_buf`), strict C11/C++17 headers (`-Wall -Wextra -Werror`), and immutable-`bytes` Python wrappers. Users own generated outputs. |

---

## Honest Ecosystem Comparison

> Comparing architectural trade-offs without hiding where WIMP is still early or slower.

| Feature | **WIMP** `v0.3.0-alpha.1` | C (hand-rolled) | Python (`struct`/Scapy) | Rust (`nom`/`deku`) | Zeek Spicy | Kaitai Struct | EverParse |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Memory safety by default | Yes (Rust runtime) | No | Yes | Yes | Yes | Host-dependent | Yes (verified C) |
| Built-in `untrusted` taint & `secret` types | **Yes** | No | No | Manual newtypes | No | No | No |
| Declarative packet expansion budgets | **Yes** | Manual | Manual | Manual | Partial | Partial | Verified bounds |
| Built-in `SARIF 2.1.0` audit manifest | **Yes** | No | No | No | No | No | No |
| Built-in `LinearRegex` | **Yes** | External lib | No (`re` backtracks) | Via `regex` crate | External | N/A | N/A |
| Zero external runtime dependencies | **Yes (`0` crates)** | Yes | Stdlib / Scapy | Crate tree | Zeek/HILTI | Runtime lib | Generated C |
| Bidirectional parse/build modes | Specified in `.wsec`/`.wimp` | Manual | Manual / Scapy | `deku` (yes) | Parse-focused | Parse-focused | Parse-focused |
| Maturity & external audit | **Alpha · unaudited** | Battle-tested | Mature | Mature | Mature | Mature | Research-grade verified |

---

<a id="benchmarks"></a>
## Benchmarks: Production Parsers &amp; Clean-VM CI

> **Reproducibility &amp; third-party status:** No independent external lab has reproduced these numbers yet. Every CI number below ran on **GitHub-hosted clean VMs** (`ubuntu-latest`), and [`scripts/reproduce.sh`](scripts/reproduce.sh) re-runs the full local verification suite offline in one command.  
> Clean-VM runs (`c3ddaf8`): [`CI`](https://github.com/DheelepN/wimp/actions/runs/52675671806) · [`Formal Proofs`](https://github.com/DheelepN/wimp/actions/runs/52675671738) · [`Spec Audit Gate`](https://github.com/DheelepN/wimp/actions/runs/52675671850) · [`OpenSSF Scorecard`](https://github.com/DheelepN/wimp/actions/runs/52675671773) · `ext_parsers` CI runs [`52539203133`](https://github.com/DheelepN/wimp/actions/runs/52539203133) &amp; [`52538198298`](https://github.com/DheelepN/wimp/actions/runs/52538198298).

### Production Parser Comparison (Primary Table · GitHub CI `ubuntu-latest`)

Raw JSON: [`benchmarks/ext_parsers_report.json`](benchmarks/ext_parsers_report.json). Scope differences are labeled explicitly — **do not** compare 12-byte header-only rates directly against full message/smuggling validation:

| Parser / Engine | Throughput | Scope (honest label) |
| :--- | :---: | :--- |
| `nom` (Rust) | `1,350.51M pps` | 12B DNS header only |
| `EverParse 3D v2026.08.21` (C `-O3`) | `301.15M pps` (`3.32 ns`) | 12B DNS header only |
| `deku` (Rust) | `223.73M pps` | 12B DNS header only |
| **`wimp_dns_zeroalloc`** (Rust) | **`68.92M pps`** | Full QNAME + pointers + budget + trailing |
| **`wimp_dns_message`** (Rust) | **`19.54M pps`** | Full allocating AST parse + checks |
| `hickory-proto` (Rust) | `7.36M pps` | Full DNS message parse |
| `Zeek Spicy v1.17.1` (`spicy-driver`) | `744.2k pps` (`1,343.7 ns`) | 12B hdr stream (`20k`; incl. CLI startup) |
| `Kaitai Struct 0.11` (Python) | `501.1k pps` (`1,995.8 ns`) | 12B DNS header only |
| `httparse` (Rust) vs **`wimp_http1`** | `19.32M` vs **`4.65M pps`** | Header-only vs full RFC 9112 §6.3 smuggling checks |

### Author AWS Dual-Architecture Burst (`c6i.xlarge` &amp; `c7g.xlarge` · 29 Dec 2026)

Raw evidence: [`benchmarks/aws_burst/summary.json`](benchmarks/aws_burst/summary.json) · [`report_x86_64_c6i_xlarge.json`](benchmarks/aws_burst/report_x86_64_c6i_xlarge.json) · [`report_arm64_c7g_xlarge.json`](benchmarks/aws_burst/report_arm64_c7g_xlarge.json).  
Environments: Ubuntu 24.04 (`Linux 7.0.0-1021-aws`), `rustc 1.101.0` (`opt-level = 3`, **`overflow-checks = true`**), `gcc 13.3.0`, `Z3 4.8.12`, `DiG 9.18.39`. All temporary EC2 instances, security group, and S3 bucket were terminated/deleted and verified gone (`404` / `InvalidGroup.NotFound`).

```mermaid
xychart-beta
    title "Native Rust Throughput (M pps, higher is better · overflow-checks = true)"
    x-axis ["DNS zero-alloc", "DNS stack-512B", "TLS + SNI", "HTTP/1.1"]
    y-axis "Million packets / sec" 0 --> 60
    bar [52.52, 13.02, 5.93, 3.79]
    bar [50.10, 11.49, 5.31, 3.89]
```

*Left bar: `x86_64` (`c6i.xlarge`, Xeon Platinum 8375C @ 2.90GHz) · Right bar: `ARM64` (`c7g.xlarge`, AWS Graviton3 @ 2.6GHz).*

| Benchmark / Gate | `x86_64` (`c6i.xlarge` Xeon 8375C) | `ARM64` (`c7g.xlarge` Graviton3) |
| :--- | :---: | :---: |
| `dns_validate_message_zeroalloc` (`5M` iters) | **`52,519,256.3 pps`** (`19.04 ns`) | **`50,095,182.3 pps`** (`19.96 ns`) |
| `DnsMessage::parse` (stack-512B bitmap) | `13,021,174.1 pps` (`76.8 ns`) | `11,493,124.2 pps` (`87.0 ns`) |
| `tls_parse_stream` + SNI extraction | `5,931,007.0 pps` (`168.6 ns`) | `5,313,617.9 pps` (`188.2 ns`) |
| `http1_parse_stream` (RFC 9112 smuggling-hardened) | `3,793,832.4 pps` (`263.6 ns`) | `3,886,402.7 pps` (`257.3 ns`) |
| `LinearRegex` `(a+)+` at `n=500` | `18.7 µs` (no match) | `24.9 µs` (no match) |
| Compression bomb (`2,143 B` → `>4,096 B` cap) | Rejected (`63.3 µs`) | Rejected (`61.7 µs`) |
| 24-target native fuzz (`500M` iters each; volume check, not coverage) | `52.548 s` · `9.52M/s` · `0` panics | `36.527 s` · `13.69M/s` · `0` panics |
| `cargo test --release` · `clippy -D warnings` | `core 2/2`, `runtime 5/5` · `rc=0` | `core 2/2`, `runtime 5/5` · `rc=0` |
| `specs/*.wsec` Rust check · Z3 SMT proofs | `25/25` · **`14/14` `UNSAT`** | `25/25` · **`14/14` `UNSAT`** |
| Python matrix · `ctypes` ↔ Rust parity | `1,549/1,549` · `10/10` exact | `1,549/1,549` · `10/10` exact |
| `dnspython` diff · Linux symlink · `triage` | `3` expected strict diffs · blocked · `REJECTED_HOST` + `REJECTED_HTTP` | `3` expected strict diffs · blocked · `REJECTED_HOST` + `REJECTED_HTTP` |

> [!WARNING]
> **Honest caveats:**
> - **Lower-bound C11 micro-loop footnote (apples-to-oranges, NOT a primary comparison):** A hand-written minimal C11 `-O3` DNS loop measured `250.26M pps` (`x86_64`) / `227.51M pps` (`ARM64`), but omits staged label-boundary rollback, multi-record looping, trailing-byte rejection, and `overflow-checks = true`. Use the **production parser table** above for fair comparison.
> - **Real coverage vs fuzz volume:** Raw exec counts (`1B+`) alone do not prove robustness. Measured coverage: Rust `llvm-cov` (`cargo test --locked --offline --workspace`, all 4 test binaries via cargo JSON) **`73.13%` lines / `71.77%` functions / `71.75%` regions** (`parser_api.rs` **`96.47%`**, `typecheck.rs` **`92.99%`**, `protocols.rs` **`89.56%`**, `validators_ext.rs` **`85.07%`**, `wimp-runtime/src/lib.rs` `81.32%`, `lsp.rs` `69.07%`, `wimp-wasm/src/lib.rs` `68.80%`, `pkg.rs` `28.49%`; `wimp-cli/src/main.rs` is `0.00%` in this unit-test-only run without CLI invocations — [`benchmarks/rust_coverage.txt`](benchmarks/rust_coverage.txt)); Python `trace` statement coverage **`72.1%`** (`1,767/2,452`, `validators_ext.py` **`89.8%`**, `parser.py` **`85.8%`** — [`benchmarks/python_coverage.json`](benchmarks/python_coverage.json)). Testing & differential fuzzing caught **8 real bugs** (3 Wave-0 + 5 v0.3, all fixed).
> - **No public `google/oss-fuzz` project yet:** Repo contains `.clusterfuzzlite/` and `cargo-fuzz` harnesses only; external `google/oss-fuzz` acceptance has not happened.
> - On both AWS runners, `rustc --crate-type=cdylib` passed (`rc=0`), **but `clang -fsanitize=address,undefined` failed to link (`rc=1`)** because `--no-install-recommends` omitted `libclang-rt-18-dev`. `ASan/UBSan/LSan` passed in WSL2 ([`benchmarks/deep_proof_report.json`](benchmarks/deep_proof_report.json)), and `.github/workflows/ci.yml` installs `libclang-rt-dev` on the `rust-workspace` job.

<details>
<summary><strong>Kaggle v5 Python benchmarks, ReDoS table, live DiG &amp; 3 real bugs caught</strong></summary>

Raw report: [`benchmarks/kaggle_v5_report.json`](benchmarks/kaggle_v5_report.json)  
Environment: `Linux-6.18.67+-x86_64-with-glibc2.39`, `Intel(R) Xeon(R) CPU @ 2.20GHz` (4 vCPUs), Python `3.13.18`, `gcc 13.3.0`, `DiG 9.18.39-0ubuntu0.24.04.8-Ubuntu`.

- **Unit & edge-case matrix:** `1,549 / 1,549` passed (`0` failures, `0` errors) on Windows (Python `3.13.5`) and Linux (Python `3.13.18`).
- **Fuzzing:** `500,000` parser mutation iterations across `11` targets in `14.717 s` (`33,975.2/s`, **`0` crashes**) + `100,000` compiler random token programs in `7.271 s` (**`0` crashes**).
- **Linux symlink-escape test (`ConfinedPath.open_beneath`):** legitimate open succeeded; direct file symlink and directory symlink escapes to `/etc/passwd` blocked.
- **Strict C11 & C++17 header checks (`-Wall -Wextra -Werror`):** both passed (`rc=0`, zero warnings).
- **Compression bomb (`2,143 B` wire → `expand_budget=4096`):** cleanly rejected (`"message expansion budget exceeded"`), `31.145 ms`, peak `tracemalloc` `38,956` bytes.
- **Honest Python throughput (median of 5 trials after 3 warmups):** WIMP Python DNS `111,058.7 pps` (`9.004 µs/op`) vs minimal unvalidated Python `struct` `1,803,340.7 pps` (`0.555 µs/op`); HTTP/1.1 `76,441.9 pps` (`13.082 µs/op`); TLS+SNI `117,324.4 pps` (`8.523 µs/op`). *(The C11 `-O3` baseline snippet in Kaggle v5 returned `available: false` and was left unmeasured rather than guessed.)*

| ReDoS `"(a+)+"` vs `"a"*n + "!"` | Python `re` (ms) | WIMP `LinearRegex` (ms) |
| :---: | :---: | :---: |
| `n = 12` | `0.311` | `0.040` |
| `n = 16` | `5.664` | `0.080` |
| `n = 20` | `65.888` | `0.076` |
| `n = 24` | `1,043.029` | `0.072` (`~14,487×` faster) |
| `n = 500` | *(not run — exponential)* | `0.843` (Rust native: `18.7 µs` `x86_64`) |

- **Live `dig` Appendix A.1 check (`DiG 9.18.39`):** confirmed `concat_f` (`-f/tmp/.../priv.txt`, no space) leaks file lines (`line-one-private.test`, `line-two-private.test`) as DNS queries (`flags=0x120`, `Z=0`, `AD=1`, `CD=0`); `-q` treated the same string as a literal query name.
- **3 expected strictness diffs vs `dnspython` (on AWS burst):** WIMP rejects `-f/etc/passwd`, `a_b.com`, and empty root `.`, while `dnspython` accepts them.
- **3 real bugs caught & fixed by testing:** HTTP/1.1 non-ASCII request-line `UnicodeDecodeError`, Latin-1 superscript `0xb3` passing `str.isdigit()` in `Content-Length`, and `CsvSafeCell` leading-space + `\t` bypass.

</details>

---

## Mainstream Security Tool Evaluations (Wave 1 · 9 Tools · 20+ Versions)

Strictly local/loopback evaluations (deterministic synthetic corpora, zero external targets, zero AWS cost) comparing **WIMP™ `v0.3.0-alpha.1`** against mainstream open-source security tools across historical and current releases. Reproducibility contract &amp; pinned tags: **[`WAVE1_MANIFEST.md`](benchmarks/mainstream/WAVE1_MANIFEST.md)** · Full report &amp; triage queue: [`benchmarks/mainstream/README.md`](benchmarks/mainstream/README.md) · [`POTENTIAL_FINDINGS.md`](benchmarks/mainstream/POTENTIAL_FINDINGS.md) · Run: **`make wave1-quick`** / **`make wave1`** / **`make wave1-docker`** / **`make wave1-proxy`**.

| Tool Suite | Versions Tested | Classification (honest label) | Key Verified Result |
| :--- | :--- | :--- | :--- |
| **BIND `dig` + Nmap** | `9.18.39` · `7.80` | Known option-injection class *(WIMP™ wrapped in front)* | Raw `dig -f` &amp; `nmap -iL` leaked dummy file lines (no shell); WIMP™ blocked **`7/7`** (`dig`) &amp; **`5/5`** (`nmap`), stripped ANSI/CRLF/bidi, neutralized CSV formulas |
| **Nginx + HAProxy** | `1.18.0`–`1.27.5` · `2.4.30`–`3.1.17` | Legacy bug (`1.20`/`2.4.36`) · Protocol ambiguity / normalization diff (`1.27.5`/`3.1.17`) | Older `1.20` &amp; `2.4.36` forwarded `XGET /victim`; latest `1.27.5` rejected (`400`) &amp; `3.1.17` normalized CL+TE → TE (both rewrote bare `\n`→`\r\n` forwarding `X-Smug: 1`). WIMP™ rejected **`12/13`** strictly |
| **Suricata + Zeek** | `6.0.4`–`8.0.9` · `6.0.4`–`9.0.2` | Default-config / scope difference *(no ET Open rules)* | WIMP™ valid `3/3`, rejected `9/10` (+`1` `need_more`); Suricata default `eve.json` `3/10` (all 4 vers); Zeek `weird.log` `3/10 → 4/10 → 5/10` |
| **Wireshark `tshark` + `tcpdump`** | `3.6.2` · `4.99.1` | Dissector vs strict rejector scope difference | WIMP™ valid `9/9`, adversarial rejected `11/12` (+`1` `need_more`), containers `2/2`, `triage` `3.8 ms`, `0` ANSI/bidi leaks; `tshark` flagged `2/12` |
| **OpenSSL (`asn1parse` + TLS)** | `1.1.1w` · `3.0.2` · `3.1.8` · `3.3.7` | Permissive CLI parsing vs strict DER | ASN.1 valid `3/3` both; strict DER adversarial rejected: WIMP™ **`6/6`**, OpenSSL `4/6` (all 4 gens); TLS 1-byte `NeedMore` **`71/71`** (`76/76`–`78/78` in v0.3 deep proof) |

---

## Extended Deep Proofs & 6 Production Demos (`v0.3`)

Full report, raw JSON evidence, real bugs caught & fixed, and honest limitations: **[`benchmarks/DEEP_PROOF.md`](benchmarks/DEEP_PROOF.md)** · **[`demos/README.md`](demos/README.md)**.

- **7 new zero-dep validators + `sink http|sql|fs` + `--strict-eof`:** `StrictJson`, `SafeUrl` (strict IANA `2000::/3` IPv6 allowlist), `PublicIpAddr`, `IpAddr`, `Cidr` (+ `cidr_contains`), `StrictUtf8`, `EmailAddr` (blocking leading `-`), exported via panic-safe C ABI `wimp_validate_ext_json`.
- **6 runnable demos (`demos/`) + 3 registry MCP guard packages:** Edge/API Gateway (`edge_gateway.wimp`), AI Agent/MCP Firewall (`ai_agent_firewall.wimp` + `wimp pkg add mcp_http_guard|mcp_sql_guard|mcp_fs_exec_guard`), OT/ICS Gateway (`ot_ics_gateway.wimp`, C11 `-Werror`), Zero-Trust M2M / C2CPO Epoch-Rotating Codec *prototype* (`m2m_order.wsec` + `c2cpo_m2m_demo.py` — **not** peer-reviewed crypto), Air-Gapped SOC Binary Triage (`soc_binary_triage.wimp`), and Python `ctypes` drop-in benchmarks (`scripts/bench_deep_demos.py`).
- **Proof highlights:** `23/23` Z3 `QF_BV` `UNSAT` · `7,000,000` new Rust fuzz execs (`0` panics, `5M` across all 7 validators) · **`0 / 25,000`** Rust↔Python diff mismatches · `StrictJson` rejected `9/9` cases Python `json.loads` silently accepted · `62/62` CIDR/IPv6 transition boundaries · `271/271` UTF-8 & `132/132` Email sweeps · `18/18` compiler rule parity · `ASan/UBSan/LSan` `100k` C11 ABI calls PASS (**`0` errors, `0` leaks, plain `-O2` RSS delta `0 KB`**) · up to **`14.54×`** `ctypes` drop-in speedup (`safe_url_imds_reject`) · C2CPO 100-epoch torture (`100/100` RT, `380/380` cross-epoch rej, `177/177` bit-flips rej, `59/59` truncations rej).
- **Future expansion plan:** Priorities 2, 3, 5, and 6 remain planned in [`docs/FUTURE_EXPANSION.md`](docs/FUTURE_EXPANSION.md).
- **5 real bugs caught & fixed** by the proof suite before publication (listed verbatim in `benchmarks/DEEP_PROOF.md`).

---

<a id="protocol-specs"></a>
## Protocol Specs (`30` Checked `.wsec`/`.wimp` Files)

<details>
<summary><strong>Browse all 30 <code>.wsec</code>/<code>.wimp</code> specs in <code>specs/</code></strong></summary>

| Category | Specs |
| :--- | :--- |
| **Network & Capture (8)** | `arp`, `eth_ipv4_udp_tcp`, `icmp`, `ipv6`, `pcap`, `pcapng_epb`, `syslog_soc`, `demo` |
| **Core Internet & Transport (10)** | `bgp`, `dhcp`, `dns`, `http1`, `http2`, `ntp`, `quic`, `smb2`, `ssh`, `tls_client_hello` |
| **Files, Security & Binary (4)** | `asn1_der`, `elf64`, `pe_coff`, `zip_local` |
| **OT / IoT (3)** | `dnp3`, `modbus_tcp`, `mqtt` |
| **AI / MCP Guard Packages (3)** | `mcp_http_guard`, `mcp_sql_guard`, `mcp_fs_exec_guard` |

*All 30 specs (`specs/*.wsec`, `specs/*.wimp`) pass both Rust `wimp check` and Python `wimp.cli check` and are indexed in `docs/registry/index.json`.*

</details>

---

<a id="quickstart"></a>
## Quickstart

### Python Reference Compiler & CLI (`v0.1.0a1`)
```bash
python -m unittest discover -s tests -q
python -m wimp.cli spec-list
python -m wimp.cli check specs/dns.wimp
python -m wimp.cli audit specs/dns.wimp --format sarif
python -m wimp.cli build specs/dns.wimp --target rust -o dist_rust
python -m wimp.cli run specs/demo.wimp
```

<details>
<summary><strong>Native Rust Workspace (<code>wimp-rs v0.3.0-alpha.1</code>), PCAP triage &amp; Python/C drop-in</strong></summary>

```bash
cd wimp-rs
cargo test --locked --offline --release
cargo clippy --locked --offline --all-targets -- -D warnings
cargo build --locked --offline --release

# CLI subcommands: check | audit | fmt | triage | bench | fuzz
./target/release/wimp check ../specs/dns.wimp
./target/release/wimp audit ../specs/dns.wimp sarif
./target/release/wimp triage capture.pcap
./target/release/wimp bench
./target/release/wimp fuzz 1000000
```

See [`docs/COOKBOOK_REPLACE_ONE_PARSER.md`](docs/COOKBOOK_REPLACE_ONE_PARSER.md) to drop `libwimp_runtime.so` into an existing Python (`ctypes`, immutable `bytes` only) or C11/C++17 (`wimp_free_buf`) codebase in under 5 minutes without rewriting the host app.

</details>

<details>
<summary><strong>Repository layout</strong></summary>

```text
.
├── wimp/           # Python reference compiler (lexer, parser, typecheck, codegen, CLI)
├── wimp-rs/        # Zero-dependency Rust workspace (wimp-core, wimp-runtime, wimp-cli)
│   └── bindings/      # Python ctypes drop-in wrapper (wimp_native.py)
├── specs/             # 27 declarative .wsec/.wimp protocol & demo specs
├── proofs/            # 14 Z3 QF_BV SMT proofs (all_kernels_z3.py, dns_name_z3.py)
├── benchmarks/        # Raw AWS dual-arch burst, Kaggle v5, and WSL2 JSON reports
├── bridges/           # Wireshark Lua dissector stub (wireshark_wimp.lua)
├── dist_{rust,c,py}/  # Sample generated artifacts (Rust crate, C11/C++17 header, Python)
├── docs/              # GitHub Pages site, SVG assets, cookbook, ADR & launch strategy
├── tests/             # 1,585-case Python unit & edge-case matrix
├── outreach/          # Outreach playbook & grant/audit/beta email templates
└── .github/workflows/ # CI (Linux/macOS/Windows + Rust + Z3), GitHub Pages, OpenSSF Scorecard
```

</details>

---

## Honest Non-Goals (Current Alpha)

- **Reference oracle + native compiler:** Python reference compiler runs alongside native `wimp-rs` (`v0.3.0-alpha.1` tagged release); both enforce the single unified v0.3 syntax ([`docs/GRAMMAR.ebnf`](docs/GRAMMAR.ebnf)) and reject legacy keywords.
- **No constant-time execution guarantee** and **no guaranteed RAM/swap erasure (zeroization)** claim.
- **No independent external security audit yet** (self-tested + fuzz + Z3 only; see [`LEVEL5_ROADMAP.md`](LEVEL5_ROADMAP.md) `D7`/`D8`).

---

<details>
<summary><strong>Citation (<code>CITATION.cff</code> / Zenodo)</strong></summary>

Machine-readable metadata lives in [`CITATION.cff`](CITATION.cff) and [`.zenodo.json`](.zenodo.json).  
*(Zenodo DOI will be added here once a versioned release archive is minted.)*

```bibtex
@software{wimp_2026,
  title   = {WIMP --- Wire Integrity \& Memory-safe Programming},
  author  = {{WIMP Contributors}},
  version = {0.3.0-alpha.1},
  year    = {2026},
  url     = {https://github.com/DheelepN/wimp},
  license = {MIT OR Apache-2.0}
}
```

</details>

---

<a id="license"></a>
## License & Contributing

Dual-licensed under either of:
- **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE)) — includes explicit patent grant & retaliation clause.
- **MIT License** ([`LICENSE-MIT`](LICENSE-MIT)).

Contributions use the **Developer Certificate of Origin (`Signed-off-by:`)** — no CLA required. See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`GOVERNANCE.md`](GOVERNANCE.md), and [`CHANGELOG.md`](CHANGELOG.md).

<p align="center">
  <sub>
    <strong>WIMP</strong> · Wire Integrity &amp; Memory-safe Programming ·
    <a href="https://dheelepn.github.io/wimp/">dheelepn.github.io/wimp</a> ·
    <a href="https://github.com/DheelepN/wimp/security/advisories/new">Report a Vulnerability</a>
  </sub>
</p>
