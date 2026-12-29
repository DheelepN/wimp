#!/bin/bash -eu
# Builds WIMP's zero-dependency native runtime as a staticlib and links the C libFuzzer harness.
cargo build --locked --offline --manifest-path "$SRC/wimp/wimp-rs/Cargo.toml" -p wimp-runtime --lib --release
clang $CFLAGS -fsanitize=fuzzer-no-link -c "$SRC/wimp/fuzz/dns_http_libfuzzer.c" -o /tmp/harness.o
clang++ $CXXFLAGS $LIB_FUZZING_ENGINE /tmp/harness.o \
  "$SRC/wimp/wimp-rs/target/release/libwimp_runtime.a" \
  -lpthread -ldl -lm -o "$OUT/wimp_runtime_fuzzer"
