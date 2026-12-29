# Governance — WIMP (Wire Integrity & Memory-safe Programming)

## License & Intellectual Property
- **Dual-licensed `MIT OR Apache-2.0`** (explicit Apache-2.0 §3 patent grant + GPLv2 compatibility via MIT). Full verbatim texts live in `LICENSE-MIT` and `LICENSE-APACHE`.
- **Contributions:** Accepted under the **Developer Certificate of Origin (DCO 1.1)** via `git commit -s` (`Signed-off-by:`), keeping contribution friction low with no CLA assignment wall.
- **Generated code outputs:** Users retain ownership of code emitted by `wimp build` from their own `.wsec`/`.wimp` specs.

## Project Guarantees
- **Eject hatch:** Every module compiles to clean, readable, zero-dependency Rust/C/Python outputs so adopters are never locked in if maintenance slows.
- **No hidden lock-in:** Open declarative spec format, offline vendored builds, deterministic audit manifests (`JSON` / `SARIF 2.1.0`).
- **Anti-hype disclosure:** Every benchmark publishes raw scripts, exact hardware/OS/compiler metadata, failures, and cases where alternatives (`C11 -O3`, `dnspython`, etc.) are faster or differ. Non-goals stay prominent.

## Maintainer Model (Target for Level 5)
- **Current status:** Single-author alpha (bus factor = 1 — explicitly flagged as blocking `D8` in `LEVEL5_ROADMAP.md`).
- **Level 5 gate:** At least **2 independent active maintainers** with commit/release rights, branch protection requiring review before merge, and an RFC process under `docs/` for breaking spec/ABI changes.
