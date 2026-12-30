# Grant Proposal Outline (NLnet NGI0-Class Application Draft)

> *Verify the target fund's current open call, eligibility rules, and budget caps before submitting.*

## Project Title
**Wire Integrity & Memory-safe Programming (WIMP): Taint-Enforced Binary Protocol Parsing & Auditable Rust/C Codegen**

## Abstract (≤150 words)
Parser vulnerabilities, command/option injection, log/CSV injection, secret leaks, and ReDoS remain root causes across critical network infrastructure. **Wire Integrity & Memory-safe Programming (WIMP™)** (`MIT OR Apache-2.0`, zero-dependency Rust core & runtime) embeds LangSec defaults directly into the language boundary: every external input starts `untrusted`, `secret` values cannot be formatted/compared/branched implicitly, `wire` specs are pure/IO-free with mandatory expansion budgets and canonical modes, and modules export clean standalone Rust/C11/Python code so adopters are never locked in. Prototype `v0.3.0-alpha.1` already ships `30` checked `.wsec`/`.wimp` specs, `13` validators (incl. `StrictJson`, `SafeUrl`, `StrictUtf8`, `EmailAddr`, `PublicIpAddr`/`IpAddr`/`Cidr`), `NeedMore` TCP streaming, `23/23` Z3 `QF_BV` proofs `UNSAT`, `52.5M pps` (`x86_64`) / `50.1M pps` (`arm64`) zero-alloc DNS validation, `1,585/1,585` Python tests, `0/25,000` Rust↔Python diff mismatches, and `1.10B+` cumulative fuzz execs (`0` panics; `8` real bugs caught & fixed). Funding completes continuous OSS-Fuzz/ClusterFuzzLite, deeper binary bodies, and an **independent third-party security audit**.

## Milestones & Deliverables (customize budget/timeline to current call)
1. **M1 — Native Rust compiler parity (`wimp-core`):** Complete AST, flow-sensitive taint/secret lattice, canonical round-trip checker, and readable Rust/C11/Python codegen with zero Python dependency.
2. **M2 — Packaging & ecosystem bridges:** `maturin` Python wheels (`Linux`/`Windows`/`macOS`, `x86_64`/`aarch64`), `wasm32` browser playground, Scapy/Wireshark drop-in adapters verified on real captures, LSP MVP.
3. **M3 — Continuous verification:** 24/7 ClusterFuzzLite (`ASan`/`UBSan`/`MSan`/`TSan` + `Miri`), differential fuzzing vs `tshark`/`dnspython`/`hickory-dns`/`httparse`, Kani bounded proofs on FFI + top 5 parsers.
4. **M4 — Independent third-party security audit:** Qualified systems/Rust/parser audit firm reviewing compiler frontend, FFI boundary, `ConfinedPath`, and top 5 protocol parsers; public summary + remediation + re-test (`0` open Critical/High).

## Public Good / Sustainability
- Permissive **`MIT OR Apache-2.0`** + **DCO** (maximizes downstream reuse in open and commercial tooling).
- Readable Rust/C eject hatch eliminates single-vendor lock-in.
- Honest published benchmarks (including where minimal `C11 -O3` is faster) and explicit non-goals.

## Links to Attach
- Public repo: `[REPO_URL]`
- Docs & raw benchmark JSON: `[DOCS_URL]`
- Zenodo DOI: `[DOI]`
- Level 5 roadmap & scorecard: `[REPO_URL]/blob/main/LEVEL5_ROADMAP.md`
