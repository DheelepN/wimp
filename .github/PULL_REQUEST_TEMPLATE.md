## Summary
<!-- What changed and why? -->

## Checklist
- [ ] Commits are signed off under **DCO (`git commit -s`)** (`MIT OR Apache-2.0`).
- [ ] No new `unsafe`, `reveal()`, `exec`, or `ffi` sites added without explanation.
- [ ] `packet` specs remain pure, bounded, and IO-free.
- [ ] Benchmarks (if touched) include raw JSON/scripts, hardware metadata, and honest comparisons.
- [ ] No constant-time, memory-erasure, or external-audit claims added without independent verification.
- [ ] Local checks pass (`unittest`, `cargo clippy --all-targets -- -D warnings`, `cargo test --release`, `proofs/all_kernels_z3.py`).
