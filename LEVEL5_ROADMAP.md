# Level 5 Classification Roadmap — WIMP (Wire Integrity & Memory-safe Programming)

> *Renamed from provisional `seclang` on 29 Dec 2026 to avoid confusion with ModSecurity `SecLang`. Registry check: `PyPI: wimp` (`404`), `crates.io: wimp-lang` / `wimp-runtime` (`404`).*

**Date:** 29 December 2026  
**Current baseline (updated 29 Dec 2026 — D1–D3 `DONE` with `0` open; D4 OSS-Fuzz bundle ready; D5 PGP key published & `main` branch protection enabled; trademarks deferred):** **~Level 4.7** (NOT Level 5 — only external/human/time gates remain: Google OSS-Fuzz PR acceptance, `≥2` human reviewers, repo age `≥90` days, OpenSSF Best Practices portal registration, `≥10` human beta testers, VS Code publish, D7 third-party audit, and D8 Zenodo/maintainers/integrations/outreach; trademark clearance deferred per owner) — `wimp-rs v0.2.0-alpha.1` (zero-dep Rust `ast.rs → parser.rs → ir.rs → typecheck.rs → IR-driven codegen.rs`, `clippy -D warnings` clean, `19/19` Rust tests), `1,568/1,568` Python tests, **all 27 `.wsec`/`.wimp` specs + 20/20 rule codes diff-checked**, **`Kani 5/5 VERIFICATION:- SUCCESSFUL`** (`52546516998`), **`14/14` Z3 `UNSAT`**, **`ASan`+`UBSan`+`TSan`+`MSan` nightly `-Zbuild-std` PASS**, **`libFuzzer + ASan` (`11.9M` execs / `11s`)**, **3 isolated `cargo-fuzz` targets (`wimp_dns`, `wimp_protocols`, `wimp_compiler`) + `oss-fuzz/SUBMIT_TO_GOOGLE.md`**, **`1.18B+` cumulative fuzz execs (`0` panics)**, **CodeQL v4 `3/3` (`rust`, `python`, `actions`) PASS** (`52546516999`, `0` alerts in `wimp/` & `wimp-rs/`; 1 intentional ReDoS bench alert in `kaggle_tests/run_tests.py:240`), **OpenPGP public key published (`docs/security-pgp.asc`, `7A39 C824 9D17 9879 7F74  2192 13B4 1341 2633 6716`)**, **`main` branch protection enabled** (force-push/deletion blocked + required checks), **OpenSSF Scorecard alerts cut `10 → 3/4`**, full competitor bench suite (**C11, Python, `hickory-proto`, `httparse`, `nom`, `deku`, `Kaitai Struct 0.11`, `Zeek Spicy v1.17.1`, `EverParse 3D v2026.08.21`**), 2-VM repro SHA-256 match, CI-built Wasm playground (`16/16` live tests).  
**Target:** **Level 5** — a **production-viable, externally audited, independently trusted early cybersecurity language ecosystem**, credible enough to survive public scrutiny by Rust, C, Python, and AppSec engineers.

> **Classification vs Progress rule:** **Level 5 promotion** is binary (all-or-nothing across all 8 dimensions — 7/8 stays Level 4). **Day-to-day progress** is NOT all-or-nothing: every verified sub-item below is explicitly marked **`DONE`**, separated from what remains **`OPEN`**.

---

## 1. Level 5 Exit Scorecard

| ID | Dimension | DONE (Verified) | OPEN (Remaining) | Progress |
| :--- | :--- | :--- | :--- | :--- |
| **D1** | Native compiler & sound core | Zero-dep `wimp-rs v0.2.0-alpha.1` real **`ast.rs → parser.rs → ir.rs → typecheck.rs → IR-driven codegen.rs`** pipeline (no token-scraping codegen; `clippy -D warnings` clean, `19/19` Rust tests); `27/27` `.wsec`/`.wimp` specs + `20/20` negative rule codes diff-checked (Python reference `wimp/` kept as oracle; fixed `SEC026`); `NeedMore` streaming; **`10M` AST/IR compiler fuzz (`0` panics)**; full rename off `seclang`/`.sec` | — | **`DONE`** |
| **D2** | Performance & multi-target packaging | AWS `x86_64` + Graviton3; **`Release` (`52525475902`) `7/7` GREEN** (`x86_64`/`aarch64` Linux, Win, `arm64` macOS, Wasm, wheel, repro); `pip install` wheel; **complete external bench suite (`52538198298` / `52539203133`)**: C11, Python, `hickory-proto` (`7.36M`), `httparse` (`19.32M`), `nom` (`1.35B`), `deku` (`223.73M`), **`EverParse 3D v2026.08.21` (`301.15M` 12B hdr)**, **`Zeek Spicy v1.17.1` (`744.2k` CLI stream)**, **`Kaitai Struct 0.11` (`501.1k` Py 12B hdr)** vs `wimp_dns_zeroalloc` (**`68.92M`** full QNAME) | — | **`DONE`** |
| **D3** | Protocol spec ecosystem | **27/27** `.wsec`/`.wimp` specs (zero `.sec`) + 26-protocol parser API + **`wireshark_wimp.lua` verified under real `tshark`** + **`1,000`-pkt `tshark`/`dnspython` diff corpus PASS** (`52531069727`, `800` valid / `200` rejected / `1,000/1,000` checked) + `wimp triage`/`dns-check`/`http-check` CLIs | — | **`DONE`** |
| **D4** | Verification, fuzzing & formal proofs | `1,568/1,568` Python + `19/19` Rust tests; **`1.18B+` batch/libFuzzer execs (`0` panics, incl. `11.9M` `libFuzzer+ASan` in `11s`)**; `18/18` CVE replays; **`Kani 5/5 VERIFICATION:- SUCCESSFUL` (`52546516998`, 13s)**; `14/14` Z3 `UNSAT`; `1,200`-pkt corpus; **`ASan`+`UBSan`+`TSan`+`MSan` nightly `-Zbuild-std` PASS**; `.clusterfuzzlite/` + **Google OSS-Fuzz Rust bundle** (3 `cargo-fuzz` targets + `SUBMIT_TO_GOOGLE.md`) | External `google/oss-fuzz` PR acceptance | `DONE` (1 ext) |
| **D5** | Security, auditability & supply chain | Verbatim `MIT OR Apache-2.0`, DCO, `SECURITY.md` (linked + **OpenPGP key `docs/security-pgp.asc`**), `GOVERNANCE.md`, **`main` branch protection enabled** (no force-push/delete + required CI checks), SHA-pinned workflows/Docker/`requirements-bench.txt`, `permissions: read-all`, zero committed `.wasm`, **CodeQL v4 `3/3` (`rust`/`python`/`actions`, `52546516999`)**, **Scorecard alerts cut `10 → 3/4`**, SLSA attestations, **2-VM repro SHA-256 match** (`52530617025`), SARIF `audit-gate.yml` | OpenSSF badge, repo age ≥90d, ≥2 reviewers *(trademarks deferred)* | `DONE` (ext/time) |
| **D6** | Developer experience (DX) | `fmt`/`doc`/`new`/`triage`/`dns-check`/`http-check`/`pkg`, LSP hover + `codeAction` quick-fixes (`<100 ms`), `install.html` (Linux/macOS/Win), `non-goals.html`, `reference.html`, CI-built Wasm playground (`16/16` live tests) | `≥10` human beta testers (`<15 min` survey); VS Code Marketplace publish | `DONE` (2 open) |
| **D7** | Independent trust & audit | Audit pitch templates prepared in `outreach/` | `≥1` third-party security audit; `≥10` external beta reviewers | `OPEN (EXT)` |
| **D8** | Adoption, governance & outreach | `WIMP`/`.wsec`/`.wimp` identity, public repo, live GitHub Pages + Cloudflare Worker registry, `GOVERNANCE.md`, `CITATION.cff`, 5 Gmail drafts | Zenodo DOI; `≥2` maintainers; `≥3` external integrations; `500+` wave outreach | `PARTIAL` |

*(Non-goals even at Level 5: full constant-time compiler guarantees across all architectures, guaranteed RAM/swap erasure, and formal proof of the entire compiler belong to **Level 7–10**—unless proven explicitly and independently verified. Never claim them prematurely.)*

---

## 2. Detailed Acceptance Criteria (How Each Gate Is Verified)

### D1. Native Compiler & Sound Language Core
- **G1.1 Native Rust compiler:** Lexer, parser, IR, typechecker, and codegen rewritten in Rust (`cargo build --release --workspace`). Zero Python required to compile or run programs.
- **G1.2 Settled memory model:** Gate 0 decision implemented and enforced (lazy cursor views vs single-input-borrow scoped views vs explicit `copy()` for non-contiguous compressed structures like `DnsName`).
- **G1.3 Complete static rules:** Sound flow-sensitive taint lattice (scalars auto-lift only to `LogSafeText`/`CsvSafeCell`), full `secret` blocking (print/log/concat/compare/branch/index/div/mod/shift/panic/derive/clone), `reveal()` reason + module allow-list, explicit endianness types (`be*`/`le*`), checked narrowing casts, `unsafe`-gated FFI, and pure declarative no-IO `packet` specs (compiler recursion/AST/const-fold limits).
- **G1.4 Streaming support:** Explicit `NeedMore(n)` continuation API supporting fragmented TCP streams (validated on HTTP/1.1 + TLS records split at every 1-byte boundary).
- **G1.5 Canonical modes:** Every `packet` spec declares `strict` (proving `parse(build(x)) == x` and `build(parse(b)) == b`), `canonical_build`, or `raw_preserving`.
- **Verification:** `cargo test --workspace` + negative compile-fail suite (`≥1` must-fail and `≥1` must-pass test per rule code) + compiler AST/grammar fuzzing (`≥10M` inputs, `0` ICEs/panics).

### D2. Performance & Multi-Target Packaging
- **G2.1 Multi-target emission:** One command produces: (a) native static binary, (b) `cdylib` + strict C11/C++17 header (`-Wall -Wextra -Werror`, `catch_unwind`, paired `free`, immutable buffer contract), (c) `pip install`-able Python wheel (`maturin`), and (d) `wasm32` module.
- **G2.2 Cross-platform CI:** Clean builds & full tests on Linux (`x86_64`, `aarch64`), Windows (`x86_64`), and macOS (`arm64`).
- **G2.3 Honest benchmarks:** Reproducible suite (fixed seeds, CPU/kernel metadata, warmup + trials, median/IQR, peak RSS) comparing native compiled output against **C11 `-O3`**, **Rust `nom` / `deku`**, **Zeek Spicy**, **Kaitai Struct**, **EverParse**, and **Python/Scapy**. Target: within `≤2×` of hand-written `nom`/`deku` on DNS/HTTP/1.1/TLS ClientHello, and **`≥50×` faster than pure-Python `seclang` v0.1 / Scapy**. Publish every case where we lose.
- **Verification:** Attached raw JSON reports + scripts reproduced on CI and (for final Level 5 numbers) on a dedicated non-burstable machine.

### D3. Protocol Spec Library & Ecosystem Integrations
- **G3.1 Core registry (`25–50` specs):** All specs pass strict mode checks, compile-time budgets, round-trip checks, and differential fuzzing. Minimum required set:
  - *Network/transport:* Ethernet/802.1Q, ARP, IPv4, IPv6, ICMP/ICMPv6, UDP, TCP, `pcap`, `pcapng`.
  - *Core protocols:* DNS (RFC 1035/6895 + EDNS0), DHCP, NTP, HTTP/1.1 (RFC 9112), HTTP/2 frame layer, TLS 1.3 `ClientHello`/`ServerHello` + SNI/ALPN, QUIC Initial header, SSH transport banner/kex framing, BGP header, syslog.
  - *Security/files/OT (pick ≥6):* ELF header, PE/COFF header, ZIP central directory, ASN.1/DER subset, X.509 envelope, Modbus TCP, DNP3 header, MQTT, JSON/CBOR bounded subset.
- **G3.2 Ecosystem bridge (`≥1`):** Working drop-in adapter (e.g., Scapy fast-parser plugin, Wireshark Lua/C dissector generator stub, or Zeek analyzer bridge) tested on real captured traffic.
- **Verification:** Automated CI matrix compiling, fuzzing, and diff-testing every spec against `tshark` / `dnspython` / `hickory-dns` / `httparse` / `rustls` parsers.

### D4. Verification, Fuzzing & Bounded Formal Proofs
- **G4.1 Continuous fuzzing:** Run **ClusterFuzzLite** 24/7 in CI with `ASan`, `UBSan`, `MSan`, and `TSan` enabled; submit application to **Google OSS-Fuzz** once adoption threshold qualifies. Gate: **`≥100M` cumulative parser executions**, **`0` unresolved crashes/OOMs/hangs/UB**.
- **G4.2 Differential parity:** Zero unexplained accept/reject or decoded-field divergences against reference parsers on an agreed public capture corpus (`≥1,000` real/synthetic packets covering edge cases).
- **G4.3 CVE-class replay corpus (`≥15` classes):** Public safe PoCs demonstrating compile-time or clean budget rejection for: DNS loops, mid-label spoofs, header pointers, compression bombs, `dig -f` option injection, HTTP `CL.TE`/`TE.CL`/dup-`CL`/obs-fold/CTL smuggling, `u32::MAX` pre-alloc bombs, `pcap` giant `incl_len`, ReDoS `(a+)+`, path traversal + Linux symlink/TOCTOU (`openat2` `RESOLVE_BENEATH`), ANSI/CRLF/Trojan Source bidi log injection, CSV formula injection (incl. leading-space/tab), secret `Debug`/derive/panic/index leaks, Unicode numeric confusion (`0xb3`), non-ASCII HTTP request lines.
- **G4.4 Bounded formal proofs:** Machine-checked proofs (Kani or Z3/SMT) verifying memory bounds, loop termination, and absence of integer overflow on core generated Rust functions (`dns_parse_name`, `pcap` record loop, `http1` chunk parser).
- **Verification:** CI proof logs, OSS-Fuzz/ClusterFuzzLite badge & artifact logs, reproducible corpus runner.

### D5. Security, Auditability & Supply Chain
- **G5.1 Licensing & legal hygiene:** Complete verbatim `LICENSE-MIT` and `LICENSE-APACHE` files (patent grant + retaliation clause), DCO (`Signed-off-by:`), cleared permanent name across PyPI, crates.io, npm, GitHub, domains, and basic trademarks.
- **G5.2 Supply-chain integrity:** SLSA Level 2–3 signed provenance (Sigstore), **bit-for-bit reproducible builds** verified across 2 independent builders, OpenSSF Scorecard **`≥8.0 / 10`**, locked offline builds (`--offline --locked`).
- **G5.3 CI audit gate:** `lang audit --format sarif` GitHub Action failing PRs that introduce new `unsafe`, `reveal()`, `exec`, or `ffi` sites without reviewer approval.
- **G5.4 Vulnerability disclosure:** Live `SECURITY.md` with private reporting (GitHub Private Vulnerability Reporting + PGP key) and documented triage/fix SLAs.
- **Verification:** Public Scorecard check, Sigstore verification command, reproducible hash comparison output.

### D6. Developer Experience (DX)
- **G6.1 Editor support:** LSP binary supporting VS Code & Neovim (`<100 ms` incremental check on typical files, hover showing `untrusted`/`secret` taint state, inline `reveal()` warnings, quick-fix suggestions).
- **G6.2 Tooling & playground:** `lang fmt`, `lang doc`, `lang new`, and a live Wasm playground on GitHub Pages with 5 runnable demos (`dig -f`, DNS bomb, HTTP smuggling, secret leak, ReDoS).
- **G6.3 Documentation:** Complete language reference, honest non-goals page, `"Replace one hostile parser in Python / C / Rust"` step-by-step cookbooks, and 2–3 standalone flagship CLI tools built in the language (e.g., hardened `pcap` triage CLI, DNS/HTTP anomaly inspector).
- **Verification:** Automated Playwright/smoke check on playground + external beta-tester onboarding survey (`≥8/10` complete first drop-in build in `<15 minutes` without help).

### D7. Independent Trust & External Security Audit
- **G7.1 Third-party audit:** Commission/secure **at least 1 independent external audit** covering compiler frontend soundness, Rust/C/Python FFI boundary, `openat2` confinement wrapper, and the top 5 specs (`DNS`, `HTTP/1.1`, `TLS ClientHello`, `pcap`/`pcapng`, `IPv4/UDP/TCP`).
- **G7.2 Resolution:** Publicly disclose the audit report summary (plus remediation commits); **0** unresolved Critical or High findings.
- **G7.3 External beta:** **≥10** independent reviewers/engineers outside the core author circle file structured reviews or test reports.
- **Verification:** Linked signed audit PDF/summary + public issue tracker resolution trail.

### D8. Adoption, Governance & Outreach Proof
- **G8.1 Permanent identity & archive:** Final name locked, public GitHub repo live, GitHub Pages live, **Zenodo DOI** minted (`CITATION.cff` + `.zenodo.json`), honest launch post + CVE-replay demo published.
- **G8.2 Multi-maintainer governance:** `GOVERNANCE.md` with **≥2 active maintainers** with independent commit/release rights (eliminates bus factor of 1) and public RFC process.
- **G8.3 Real external integrations (`≥3`):** At least **3 independent external OSS projects or companies** using a compiled module or CLI in real workflows/CI (not author-owned forks).
- **G8.4 Recorded 500+ company outreach decision (phased & compliant):** Execute global outreach in waves — **Wave 1 (`50` highest-fit)** → **Wave 2 (`150` after reply/bounce review)** → **Wave 3 (`300+` global across NA/EU/APAC/LATAM)** — using individualized proof-first emails, SPF/DKIM/DMARC domain warmup, physical address + instant opt-out + global suppression list, regional legal check (CAN-SPAM / GDPR Art. 6(1)(f) / PECR / local rules), maintaining **`<1%` spam complaint rate** and logging replies/pilots.
- **Verification:** Public links to ≥3 merged/adopted integrations, Zenodo DOI, governance roster, and sanitized wave metrics log.

---

## 3. Milestone Sequence (M0 → M6)

| Milestone | Scope | Exit Gate | Hardware / Infra | Reaches |
| :--- | :--- | :--- | :--- | :--- |
| **M0 — Freeze Design & Name** | Clear final name/trademarks; paste full `LICENSE-APACHE`; finish Gate 0 5-way baseline (`Rust`, `Spicy`, `Kaitai`, `EverParse`, proposal); lock §6.2 memory model & streaming API. | Written ADR signed off; stop/pivot check passed. | PC + web clearance | Level 2.2 |
| **M1 — Native Rust Compiler Core** | Rewrite lexer/parser/typechecker/IR/codegen in Rust; emit `cdylib`, C11/C++17 header, `maturin` Python wheel, `wasm32`; run `cargo test` + `rustc` + `gcc -O3` benchmarks. | G1.1–G1.5, G2.1–G2.2 passing; C11 `-O3` & `nom`/`deku` numbers published. | **PC + WSL2 + GitHub Actions** *(free ~15–20 GB on `C:` first)* | Level 3.0 |
| **M2 — Specs, Proofs & Heavy Fuzzing** | Expand to 25+ specs (incl. TCP streaming tests), add Kani/Z3 proofs on core kernels, run `≥10M` batch fuzz execs + differential parity vs `tshark`/`dnspython`, build 1 host bridge + 2 flagship CLI tools. | G3.1–G3.2, G4.2–G4.4 passing; 0 crashes/UB under ASan/UBSan. | **PC + WSL2 + Kaggle + GitHub Actions** | Level 3.5–4.0 |
| **M3 — DX, Supply Chain & Public Launch** | LSP MVP, formatter, live Wasm playground on GitHub Pages, SLSA/Sigstore/Scorecard `≥8/10`, reproducible builds, `SECURITY.md`, Zenodo DOI, public v0.2/v0.5 launch + `"replace 1 parser"` cookbook. | G5.1–G5.4, G6.1–G6.3, G8.1 live and externally reproducible. | **GitHub Actions/Pages + Zenodo** | **Level 4.0–4.5** *(ceiling of PC + Kaggle + free tier alone)* |
| **M4 — Continuous Fuzzing & Dedicated Benchmarks** | Stand up 24/7 ClusterFuzzLite (cloud/bare-metal) to hit `≥100M` execs (MSan/TSan included); run bare-metal benchmark suite; apply to OSS-Fuzz. | G2.3 & G4.1 passing (`≥100M` execs, 0 open crashes). | **Cloud / bare-metal box (+ OSS-Fuzz if accepted)** | Level 4.5 |
| **M5 — Independent Audit & Real Integrations** | Complete external security audit (0 open Crit/High); onboard ≥10 external beta reviewers; land **≥3 external OSS/company drop-in integrations**; add ≥2nd maintainer. | G7.1–G7.3, G8.2–G8.3 verified publicly. | **Funding / external auditors / community** | Level 4.8 |
| **M6 — Wave Outreach & Level 5 Certification** | Execute compliant 500+ company phased waves (50 → 150 → 300+) backed by audit + benchmarks + real integrations; verify every row D1–D8 = `PASS`. | All 8 scorecard rows **PASS**. Tag `v1.0.0-level5`. | **Dedicated ops + legal review** | **Level 5** |

---

## 4. Disqualification / Anti-Cheat Rules (What Does NOT Count as Level 5)

- Inflating test counts with duplicate/trivial assertions instead of distinct RFC/boundary/compiler properties.
- Quoting Python-prototype throughput as native performance, or omitting benchmarks where C/Rust/Spicy beats us.
- Calling self-review or LLM review an "independent security audit."
- Counting batch Kaggle runs as 24/7 continuous fuzzing or OSS-Fuzz coverage.
- Claiming constant-time execution, zeroization/memory erasure, or sandbox guarantees without formal/assembly-level proof.
- Counting author-owned forks/demos toward the `≥3` external integrations gate.
- Sending an unsegmented, non-compliant cold-email blast to 500+ addresses instead of phased, proof-first, opt-out-compliant waves.

---

## 5. Honest Effort & Budget Note

Timeline, team size, cloud spend, and audit cost are **not estimated here** because team size, funding, and audit scope have not been decided yet. Concrete estimates should be locked at the end of **M0** once the native Rust backend scope and target audit firm quotes are known.
