# Submitting WIMP to Google OSS-Fuzz

Everything required on the WIMP repository side is ready:

- `fuzz/Cargo.toml` — isolated standalone `cargo-fuzz` package (`[workspace]`, keeps `wimp-rs/` zero-dependency)
- `fuzz/fuzz_targets/wimp_dns.rs` — zero-alloc + AST DNS parser + `Hostname::parse_labels`
- `fuzz/fuzz_targets/wimp_protocols.rs` — all 26 protocols via `parser_api::parse_to_json`
- `fuzz/fuzz_targets/wimp_compiler.rs` — full `wimp-core` AST/IR/typechecker + IR-driven Rust codegen
- `oss-fuzz/project.yaml` — Rust-compliant config (`language: rust`, `libfuzzer`, `address` only)
- `oss-fuzz/Dockerfile` — SHA-256-pinned `gcr.io/oss-fuzz-base/base-builder-rust`
- `oss-fuzz/build.sh` — builds all 3 targets with `cargo fuzz build --fuzz-dir fuzz -O --debug-assertions`

## Local Verification (requires Docker)

```bash
git clone https://github.com/google/oss-fuzz.git
mkdir -p oss-fuzz/projects/wimp
cp oss-fuzz/project.yaml oss-fuzz/Dockerfile oss-fuzz/build.sh oss-fuzz/projects/wimp/
cd oss-fuzz
python3 infra/helper.py build_image wimp
python3 infra/helper.py build_fuzzers --sanitizer=address wimp
python3 infra/helper.py run_fuzzer wimp wimp_dns -- -max_total_time=30
python3 infra/helper.py run_fuzzer wimp wimp_protocols -- -max_total_time=30
python3 infra/helper.py run_fuzzer wimp wimp_compiler -- -max_total_time=30
```

## Opening the PR on `google/oss-fuzz`

Note: Google OSS-Fuzz accepts new projects only when they meet OSS-Fuzz's criticality/user-base criteria (external review by Google maintainers). Open a PR adding `projects/wimp/{project.yaml,Dockerfile,build.sh}` to https://github.com/google/oss-fuzz once you have tested `helper.py` above and can point reviewers to active adoption/downstream usage.
