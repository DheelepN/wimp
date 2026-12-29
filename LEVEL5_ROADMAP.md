# Level 5 Classification Roadmap — WIMP (Wire Integrity & Memory-safe Programming)

> *Renamed from provisional `seclang` on 29 Dec 2026 to avoid confusion with ModSecurity `SecLang`. Registry check: `PyPI: wimp` (`404`), `crates.io: wimp-lang` / `wimp-runtime` (`404`).*

**Date:** 29 December 2026  
**Current baseline (updated 29 Dec 2026 after full `wimp` / `.wsec` / `.wimp` rename & D1–D6 hardening):** **~Level 4.4** (NOT Level 5 — external gates D7/D8, OSS-Fuzz acceptance, `nom`/`deku`/Spicy/Kaitai/EverParse benches, `tshark`/`hickory-dns`/`rustls` diff suite, Kani, `MSan`, branch protection, PGP key, and `≥10` human beta testers remain open) — `wimp-rs v0.2.0-alpha.1` (zero-dep Rust; `wimp-core`, `wimp-runtime`, `wimp-cli`, `wimp-wasm`), `cargo clippy --locked --offline --all-targets -- -D warnings` clean (`0` warnings), `18/18` Rust tests, `1,568/1,568` Python tests, **all 27 `.wsec`/`.wimp` specs** checked (**zero `.sec` files remain**), `ASan`/`UBSan`/`TSan` PASS, `14/14` Z3 SMT proofs `UNSAT`, **`1,135,600,000+` cumulative fuzz execs (`0` panics/crashes)**, `wimp_lang` PEP 427 wheel (`pip install` verified on Windows & `WimpNative` DNS call verified on Linux), CI-built `wimp_playground.wasm` (`16/16` live tests, **no binary `.wasm` committed in git**), `install.html`, `non-goals.html`, `playground.html`, `reference.html`, LSP hover + `codeAction` quick-fixes (`<100 ms`), `triage`/`dns-check`/`http-check` CLIs, `permissions: read-all` + full SHA-pinned workflows.  
**Target:** **Level 5** — a **production-viable, externally audited, independently trusted early cybersecurity language ecosystem**, credible enough to survive public scrutiny by Rust, C, Python, and AppSec engineers.

> **Classification rule:** Level 5 is **binary (all-or-nothing)** across all 8 dimensions below. Reaching 7 out of 8 stays Level 4. No single metric (e.g., test count or stars) can substitute for missing dimensions.

---

## 1. Level 5 Exit Scorecard

| ID | Dimension | Current (~Level 4.2–4.3) | Mandatory Level 5 Gate | Primary Compute / Resource | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **D1** | Native compiler & sound core | `wimp-rs v0.2.0-alpha.1` (zero deps, `clippy -D warnings` clean); `27/27` `.wsec`/`.wimp` specs; `SEC001`–`SEC030` parity matrix (`wimp-core 5/5`); `NeedMore` streaming; `10M` compiler fuzz (`0` panics) *(full AST/codegen unification remaining)* | Native Rust compiler; zero Python runtime dep; sound taint/secret/view checking; TCP streaming `NeedMore(n)` | PC + WSL2 | `IN PROGRESS` |
| **D2** | Performance & multi-target packaging | AWS `x86_64` + Graviton3 verified; **`Release & Provenance` (`52525475902`) `7/7` GREEN** (`x86_64` Linux, `aarch64` Linux, `x86_64` Windows, **`arm64` macOS**, `wimp_runtime.wasm` + `wimp_playground.wasm`, `wimp_lang` wheel, double-build match); **`competitor-bench.yml` (`52528093920`) GREEN** (`wimp_dns_zeroalloc 72.43M`, `wimp_dns_message 21.49M` vs `hickory-proto 8.14M`, `nom 1.30B` & `deku 322.28M` 12B hdr-only, `wimp_http1 5.47M` vs `httparse hdr-only 23.21M`) *(Spicy/Kaitai/EverParse remaining)* | Compiled `cdylib`/`rlib`, C ABI, `maturin` Python wheels, static binaries (Linux/Win/macOS), Wasm; honest benchmarks vs C11 `-O3`, `nom`, `deku`, Spicy, Kaitai, EverParse | PC + WSL2 + GitHub Actions + 1 bare-metal bench box | `IN PROGRESS` |
| **D3** | Protocol spec ecosystem | **27** `.wsec`/`.wimp` specs checked in **both Python & Rust** (zero `.sec`) + 26-protocol parser API + **`wireshark_wimp.lua` verified under real `tshark`** (`TSHARK_LUA_BRIDGE=PASS`) + `wimp triage`/`dns-check`/`http-check` *(full `1,000`-pkt external `tshark`/`rustls` capture corpus remaining)* | **25–50** fuzzed, versioned core RFC specs + **≥1** host ecosystem bridge (e.g., Scapy drop-in / Zeek or Wireshark dissector stub) | PC + WSL2 + Kaggle + Contributors | `IN PROGRESS` |
| **D4** | Verification, fuzzing & formal proofs | `1,568` Python tests + `18` Rust tests; **`1,135,600,000+` batch fuzz execs (`0` panics)**; `18/18` CVE replays; **`14/14` Z3 SMT proofs `UNSAT`**; WSL2 **`ASan`/`UBSan`/`TSan` PASS** *(24/7 OSS-Fuzz, `MSan`, Kani on emitted Rust, external `tshark` corpus remaining)* | **≥100M** cumulative fuzz execs (ClusterFuzzLite 24/7 or OSS-Fuzz), ASan/UBSan/MSan/TSan clean, differential parity vs reference tools, `≥15` CVE-class replays, bounded formal proofs (Kani/Z3) on core kernels | Kaggle + Cloud/ClusterFuzzLite/OSS-Fuzz | `IN PROGRESS` |
| **D5** | Security, auditability & supply chain | `MIT OR Apache-2.0`, DCO, `SECURITY.md`, `GOVERNANCE.md`, SHA-pinned workflows (incl. `upload-sarif`), top-level `permissions: read-all`, zero committed `.wasm` binaries, SLSA attestations, double-build hash match *(numeric Scorecard `≥8.0/10`, branch protection, user PGP key & trademark search remaining)* | Full `MIT OR Apache-2.0` texts, SLSA L2–L3 Sigstore provenance, reproducible builds (2 independent runners), OpenSSF Scorecard `≥8/10`, `SECURITY.md` + private reporting SLA, `--offline --locked`, no compile-time code execution | GitHub Actions | `IN PROGRESS` |
| **D6** | Developer experience (DX) | `fmt`/`doc`/`new`/`triage`/`dns-check`/`http-check`/`pkg`, LSP hover + `codeAction` quick-fixes (`<100 ms`), `install.html` (Linux/macOS/Win), `non-goals.html`, `reference.html`, live CI-built Wasm playground (`16/16` tests) *(`≥10` beta-tester survey & VS Code publish remaining)* | LSP MVP (VS Code/Neovim, `<100 ms` diagnostics, taint/secret hover), formatter, live Wasm playground, GitHub Pages docs + `"replace 1 parser"` cookbook | PC + GitHub Pages | `IN PROGRESS` |
| **D7** | Independent trust & audit | Self-tested only (no external audit) | **≥1 independent third-party security audit** (compiler, FFI boundary, top 5 specs), public summary, **0** open Critical/High findings; **≥10** external beta reviewers | Funding / External Auditors | `NOT STARTED` |
| **D8** | Adoption, governance & outreach | Provisional name, 1 author, 0 external PRs, outreach decision recorded (`500+`) | Cleared permanent name + trademarks + registries; Zenodo DOI; **≥2 independent maintainers**; **≥3 merged/production external OSS drop-in integrations**; compliant **500+** worldwide phased outreach executed & tracked | External / Community | `NOT STARTED` |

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
