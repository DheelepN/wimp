#!/bin/bash -eu
# Google OSS-Fuzz build script for WIMP (3 coverage-guided cargo-fuzz Rust targets).
cd "$SRC/wimp"
cargo fuzz build --fuzz-dir fuzz -O --debug-assertions
for target in wimp_dns wimp_protocols wimp_compiler; do
    cp "fuzz/target/x86_64-unknown-linux-gnu/release/$target" "$OUT/$target"
done
