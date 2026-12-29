# Launch, License, and Hosting Strategy — WIMP (Wire Integrity & Memory-safe Programming)

**Date:** 29 December 2026  
**Identity update:** Renamed from provisional `seclang` (collides with ModSecurity `SecLang`) to **`WIMP` — Wire Integrity & Memory-safe Programming** (`PyPI: wimp` = `404`, `crates.io: wimp-lang`/`wimp-runtime` = `404`). Lead with the full form **`Wire Integrity & Memory-safe Programming`** in all outreach emails, grants, and academic pitches.  
**Scope:** Covers public-release readiness, license & contributor model, `dheelep.page` subdomain vs dedicated domain, and the realistic path from **`~Level 4.2–4.3`** to **Level 5** (including the recorded **500+ companies worldwide** phased outreach decision).

> *Not formal legal advice.* Have a qualified IP/OSS attorney confirm trademark clearance and outbound outreach compliance (CAN-SPAM / GDPR / PECR) before permanent launch or large-scale emailing.

---

## 1. License Strategy (Goal: Maximum Adoption & Enterprise Dependence)

**Recommended license:** Dual-license **`MIT OR Apache-2.0`** (already configured in `seclang-rs/Cargo.toml`, `pyproject.toml`, and `CITATION.cff`; verbatim Apache-2.0 text now installed in `LICENSE-APACHE`).

| License | Enterprise Adoption | Patent Protection | GPLv2 Compat | Copyleft Risk | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`MIT OR Apache-2.0`** | **Highest** (Rust ecosystem standard) | **Yes** (Apache-2.0 §3 patent grant + litigation termination) | **Yes** (via MIT) | None | **USE THIS** |
| `Apache-2.0` only | High | Yes | Weak / debated for pure GPLv2 | None | Good, slightly less flexible for GPLv2 tools |
| `MIT` only | High | No explicit patent grant | Yes | None | Weaker for security/protocol vendors |
| `MPL-2.0` | Medium | Yes | Indirect | File-level | Extra legal review friction for drop-in parsers |
| `GPL-3.0` / `AGPL-3.0` | Low for embedded libraries | Yes | No (`GPL-2.0-only`) | Strong | Kills corporate/vendor drop-in adoption |

### Companion legal decisions
- **Contributions:** Keep **DCO (`Signed-off-by:`)** instead of a heavy CLA. Lowers friction for external PRs and aligns with `MIT OR Apache-2.0` projects (Linux, Rust ecosystem tooling).
- **Generated code outputs (`dist_rust/`, `dist_c/`, `dist_py/`):** Explicitly state in `README.md` and codegen headers that **users own compiled/generated outputs** from their own `.sec` specs (no runtime copyleft contamination).
- **SPDX headers:** Add `// SPDX-License-Identifier: MIT OR Apache-2.0` (and `#` in Python) across source files before v0.2 tag.
- **Name & trademark clearance:** `seclang` is **provisional** (earlier *Kavacha* was dropped due to existing `kavach` crate). Before locking domains/PyPI/crates.io, verify conflicts across: USPTO/EUIPO/WIPO trademarks, GitHub orgs, crates.io, PyPI, npm, and `.org`/`.dev`.
- **Single-author notice:** Keep `Copyright (c) 2026 <Your Legal Name or Project Org> and contributors` accurate once you pick the permanent org name.

---

## 2. Hosting Strategy: `dheelep.page` Subdomain vs Dedicated Domain

**Short answer:** Use a **`dheelep.page` subdomain right now** for alpha/preview — **buy a dedicated neutral domain later** before external outreach (Wave 1–3) and Level 5 certification.

| Phase | Recommended URL | Why |
| :--- | :--- | :--- |
| **Phase 0–1 (now, provisional name, v0.2 alpha)** | **`<provisional>.dheelep.page`** *(or free `<org>.github.io/<repo>`)* | `$0` cost, instant TLS/Cloudflare/GitHub Pages, **zero risk of buying the wrong domain** before trademark clearance; easy 301 redirect later. |
| **Phase 2+ (permanent name cleared, pre-outreach, Level 5)** | **Dedicated neutral domain** (e.g., `<finalname>.org` or `<finalname>.dev`, plus GitHub **organization** rather than personal user repo) | Signals **community neutrality & low bus factor**. Enterprise CISOs and open-source maintainers trust `finalname.org` / `github.com/finalname-lang/` far more than a personal subdomain (`dheelep.page`). |

### Critical email-reputation warning
- **Do NOT** send 500+ Wave 1–3 outreach emails from `dheelep.page` or your personal Gmail/inbox.
- When you reach Phase 4 outreach, warm up a **separate dedicated domain/subdomain** with SPF, DKIM, DMARC, real physical mailing address, instant unsubscribe, and global suppression list so your personal site's reputation can never be hurt.

---

## 3. Proper Public Launch & Path to Level 5 Strategy

> **Honesty rule:** You can push engineering, fuzzing, CI, packaging, and docs to **`~Level 4.5`** yourself. True **Level 5** is binary across `D1`–`D8` and **requires independent humans** (`D7` audit, `D8` ≥2 maintainers + ≥3 external integrations, 24/7 OSS-Fuzz).

### Phase 0 — Pre-Release Cleanup (before flipping repo public; `$0`)
1. Finalize permanent name + create a neutral **GitHub Organization** (`github.com/<finalname>/...`).
2. Confirm verbatim `LICENSE-MIT` + `LICENSE-APACHE` (done locally) and enable **DCO** check app on GitHub.
3. Fix remaining engineering gaps:
   - Full AST/typecheck/codegen parity inside `seclang-rs` (remove Python compiler dependency for v0.2/v0.3).
   - Install `libclang-rt-18-dev` (exact package matching `clang` version) in CI so `ASan`/`UBSan` runs green on GitHub Actions `x86_64` + `aarch64`.
   - Add `MSan`/`TSan` + `Miri` jobs on `seclang-runtime` FFI boundary.
   - Prebuild `maturin` Python wheel + `wasm32` playground + static binaries (`Linux x86_64/aarch64`, `Windows x86_64`, `macOS arm64`).
   - Enable GitHub **Private Vulnerability Reporting**, **Branch Protection**, **CodeQL**, **OpenSSF Scorecard**, and **Sigstore/SLSA** build provenance.
4. Set up docs site on **`seclang.dheelep.page`** (CNAME → GitHub Pages) with prominent honest non-goals, AWS dual-arch + Kaggle v5 raw JSON reports, and `"replace 1 parser"` cookbook.
5. Do **one final explicit check** before pushing public (never publish secrets, `~/.aws`, `aws_state.json` if you prefer it private, or personal emails in git history).

### Phase 1 — Soft Public Launch (`v0.2.0-alpha.1` → `v0.2.0`; `$0`)
- Publish repo + Pages + **Zenodo DOI** (`CITATION.cff` + `.zenodo.json`).
- Lead with **proof, not hype**: live `dig -f/etc/passwd` appendix reproduction, `2,143 B` DNS bomb rejection, `52.5M pps` zero-alloc Rust DNS (`x86_64`) / `50.1M pps` (`Graviton3`), honest `4.5–4.8×` gap vs minimal `C11 -O3`, `1.1B+` cumulative fuzz execs, `14/14` Z3 proofs `UNSAT`, and the `3` real bugs our own fuzzer caught.
- Ship **2 concrete drop-in wedges** (how real adoption starts):
  1. Python `ctypes` / wheel drop-in replacing hostile DNS/HTTP/TLS parsing in existing SOC scripts.
  2. `seclang triage` standalone PCAP → sanitized NDJSON CLI (zero `libpcap` C code).

### Phase 2 — Community Break-It Beta & First Real Adopters (`G7.3` + `G8.3`; `$0`)
- Post scoped *"try to break it"* invitation to **`r/rust`**, **`r/netsec`**, **Hacker News (Show HN)**, **Lobste.rs**, **LangSec**, and university CTF communities.
- Goal: **`≥10` independent technical reviews/issues** (`G7.3`), recruit **≥1 co-maintainer** (`G8.2`), and land **≥3 external OSS PRs/integrations** (`G8.3`) — e.g., Scapy helper, Zeek/Wireshark plugin, small SOC tool using the Rust crate or Python wheel.
- Turn on **ClusterFuzzLite** 24/7 in CI; once external adoption qualifies, submit to **Google OSS-Fuzz**.

### Phase 3 — Zero-Cost Independent Audit (`G7.1`; `$0` to you)
- **Apply in parallel (once public + clean docs + early adopters exist):**
  1. **1–2 university security / PL labs** (joint thesis/paper auditing `seclang-core` + FFI + top 5 parsers → signed public report).
  2. **NLnet Foundation** (NGI0 funds — open to younger security/networking projects).
  3. **OSTIF / OpenSSF Alpha-Omega / Sovereign Tech Fund** (after `≥3` real downstream users).
- Fix every Critical/High finding publicly and request re-test.

### Phase 4 — Dedicated Domain + Compliant 500+ Worldwide Outreach (`G8.4`)
- Lock dedicated domain (`<finalname>.org` / `.dev`), set up redirect from `*.dheelep.page`, warm up separate outreach sender domain (SPF/DKIM/DMARC).
- Execute recorded **500+ companies worldwide** target in **compliant phased waves**:
  - **Wave 1 (`50` highest-fit security/infra/network teams):** personalized proof-first note linking the audit summary + 1 matching CVE-class parser drop-in. Pause and evaluate replies/bounces (`<1%` complaint target).
  - **Wave 2 (`150` teams):** only after Wave 1 learnings fix objections/packaging friction.
  - **Wave 3 (`300+` global NA/EU/APAC/LATAM):** segmented by stack (`Python`, `Rust`, `C/Go`, `OT/ICS`), compliant with CAN-SPAM / GDPR Art. 6(1)(f) / PECR / opt-out suppression.

---

## 4. Exact Decisions Needed From You Before Flipping Public
1. **Permanent project name** (keep `seclang` after clearance, or choose a cleared name?).
2. **GitHub host** (new neutral GitHub Organization vs your personal GitHub account?).
3. **Preview URL** (`seclang.dheelep.page` CNAME vs default `*.github.io` for now?).
4. **Copyright line** (legal name/org to put in `LICENSE-MIT` and `CITATION.cff`?).
5. **Confirm public push** (explicit "yes, push repo X public").
