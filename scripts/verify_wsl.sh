#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
cd /mnt/c/Users/dheel/Documents/Phd/Research/seclang

echo "=== 1. Z3 FORMAL SMT PROOFS ==="
python3 proofs/dns_name_z3.py

echo "=== 2. CARGO TEST + BUILD (NATIVE RUST WORKSPACE) ==="
export CARGO_TARGET_DIR=/tmp/seclang-target
cargo test --manifest-path seclang-rs/Cargo.toml --release
cargo build --manifest-path seclang-rs/Cargo.toml --release --bin seclang

echo "=== 3. NATIVE RUST CHECK ALL .SEC SPECS ==="
PASS=0
TOTAL=0
for f in specs/*.sec; do
    TOTAL=$((TOTAL+1))
    if /tmp/seclang-target/release/seclang check "$f" >/dev/null; then
        PASS=$((PASS+1))
    else
        echo "FAIL: $f"
    fi
done
echo "Specs passed (native Rust): $PASS / $TOTAL"

echo "=== 4. NATIVE RUST BENCH ==="
/tmp/seclang-target/release/seclang bench

echo "=== 5. NATIVE RUST 100M FUZZ ==="
/tmp/seclang-target/release/seclang fuzz 100000000

echo "=== 6. DIST_RUST CDYLIB + C11 ABI LINK TEST ==="
rustc --edition=2021 --crate-type=cdylib -O dist_rust/src/lib.rs -o /tmp/libseclang_gen.so
cat > /tmp/test_abi.c << 'EOF'
#include <stdio.h>
#include <stdint.h>
#include "dist_c/seclang_gen.h"
int main(void) {
    const uint8_t ok[] = {0x12,0x34,0x01,0x20,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
    SecBuf out = {0,0,0};
    int32_t rc1 = seclang_dns_validate_query(ok, sizeof(ok), 4096, &out);
    if (rc1 != 0) { printf("FAIL valid rc=%d\n", rc1); return 1; }
    printf("OK valid host=%.*s\n", (int)out.len, (const char*)out.ptr);
    seclang_free_buf(out);
    const uint8_t loop[] = {0x12,0x34,0x01,0x20,0,1,0,0,0,0,0,0,0xc0,0x0c,0,1,0,1};
    if (seclang_dns_validate_query(loop, sizeof(loop), 4096, &out) != -2) return 2;
    const uint8_t inj[] = {0x12,0x34,0x01,0x20,0,1,0,0,0,0,0,0,13,'-','f','/','e','t','c','/','p','a','s','s','w','d',0,0,1,0,1};
    if (seclang_dns_validate_query(inj, sizeof(inj), 4096, &out) != -2) return 3;
    if (seclang_dns_validate_query(NULL, 0, 4096, &out) != -1) return 4;
    printf("ALL C ABI TESTS PASS\n");
    return 0;
}
EOF
gcc -std=c11 -Wall -Wextra -Werror /tmp/test_abi.c -I. -L/tmp -lseclang_gen -Wl,-rpath,/tmp -o /tmp/test_abi
/tmp/test_abi

echo "=== 7. C ABI UNDER ASAN + UBSAN ==="
gcc -std=c11 -O1 -g -fsanitize=address,undefined /tmp/test_abi.c -I. -L/tmp -lseclang_gen -Wl,-rpath,/tmp -o /tmp/test_abi_san
/tmp/test_abi_san

echo "=== 8. C11 -O3 DNS BENCHMARK BASELINE ==="
cat > /tmp/dns_c_bench.c << 'EOF'
#define _POSIX_C_SOURCE 199309L
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
static int parse_dns_fast(const uint8_t *b, size_t n) {
    if (n < 12) return -1;
    size_t p = 12, wire = 1;
    while (1) {
        if (p >= n) return -1;
        uint8_t k = b[p] >> 6;
        if (k == 0) {
            uint8_t l = b[p] & 63;
            if (l == 0) return (int)(p + 1);
            wire += l + 1;
            if (wire > 255 || p + 1 + l > n) return -1;
            p += 1 + l;
        } else return -1;
    }
}
int main(void) {
    const uint8_t pkt[] = {0x12,0x34,0x01,0x20,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
    const int ITERS = 10000000;
    volatile int sink = 0;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < ITERS; i++) sink += parse_dns_fast(pkt, sizeof(pkt));
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double s = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) * 1e-9;
    printf("{\"c11_o3_dns_iters\": %d, \"sec\": %.6f, \"pps\": %.1f, \"ns_per_op\": %.2f, \"sink\": %d}\n", ITERS, s, ITERS/s, (s/ITERS)*1e9, sink);
    return 0;
}
EOF
gcc -O3 -std=c11 /tmp/dns_c_bench.c -o /tmp/dns_c_bench
/tmp/dns_c_bench

echo "=== 9. NATIVE RUST AUDIT SARIF SAMPLE ==="
/tmp/seclang-target/release/seclang audit specs/dns.sec sarif
echo "=== 10. CARGO CLIPPY ==="
cargo clippy --manifest-path seclang-rs/Cargo.toml --all-targets 2>&1 | tail -n 30
echo "=== COMPLETE ==="
