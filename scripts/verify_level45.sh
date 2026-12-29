#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR=/tmp/seclang-target
cd /mnt/c/Users/dheel/Documents/Phd/Research/seclang

echo "=== 1. Z3 14-PROOF SMT SUITE ==="
python3 proofs/all_kernels_z3.py

echo "=== 2. CARGO TEST (CORE + RUNTIME + 18 EXTENDED PARSERS) ==="
cargo test --manifest-path seclang-rs/Cargo.toml --release

echo "=== 3. CARGO CLIPPY (STRICT) ==="
cargo clippy --manifest-path seclang-rs/Cargo.toml --all-targets

echo "=== 4. BUILD CLI + CDYLIB ==="
cargo build --manifest-path seclang-rs/Cargo.toml --release --workspace

echo "=== 5. NATIVE RUST OPTIMIZED BENCH (STACK 512B BITMAP) ==="
/tmp/seclang-target/release/seclang bench

echo "=== 6. 24-TARGET 100M NATIVE RUST FUZZ ==="
/tmp/seclang-target/release/seclang fuzz 100000000

echo "=== 7. PYTHON CTYPES DROP-IN + DIFFERENTIAL PARITY VS PURE PYTHON ==="
python3 - << 'PY'
import struct, sys
sys.path.insert(0, ".")
sys.path.insert(0, "seclang-rs/bindings/python")
from seclang_native import SeclangNative, SeclangNativeError
from seclang.runtime import DnsMessage, Hostname, SecError

nat = SeclangNative("/tmp/seclang-target/release/libseclang_runtime.so")
def enc(s): return bytes([len(s)]) + s
corpus = [
    struct.pack("!HHHHHH", 1, 0x0120, 1, 0, 0, 0) + enc(b"example") + enc(b"com") + b"\x00\x00\x01\x00\x01",
    struct.pack("!HHHHHH", 2, 0x0120, 1, 0, 0, 0) + enc(b"-f/etc/passwd") + b"\x00\x00\x01\x00\x01",
    struct.pack("!HHHHHH", 3, 0x0120, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01",
    struct.pack("!HHHHHH", 4, 0x0120, 1, 0, 0, 0) + enc(b"a"*63) + enc(b"b"*63) + enc(b"c"*63) + enc(b"d"*61) + b"\x00\x00\x01\x00\x01",
    struct.pack("!HHHHHH", 5, 0x0120, 1, 0, 0, 0) + enc(b"a"*63) + enc(b"b"*63) + enc(b"c"*63) + enc(b"d"*62) + b"\x00\x00\x01\x00\x01",
    struct.pack("!HHHHHH", 6, 0x0120, 1, 0, 0, 0) + enc(b"a_b") + enc(b"com") + b"\x00\x00\x01\x00\x01",
    b"\x01\x02",
    struct.pack("!HHHHHH", 7, 0x0120, 1, 0, 0, 0) + b"\x00\x00\x01\x00\x01", # root name rejected by Hostname
    struct.pack("!HHHHHH", 8, 0x0120, 1, 0, 0, 0) + enc(b"xn--bcher-kva") + enc(b"example") + b"\x00\x00\x01\x00\x01",
    struct.pack("!HHHHHH", 9, 0x0120, 1, 0, 0, 0) + enc(b"example") + enc(b"com") + b"\x00\x00\x01\x00\x01\xff", # trailing byte
]
agree = 0
for i, pkt in enumerate(corpus):
    try:
        py_h = Hostname.parse(DnsMessage.parse(pkt, expand_budget=4096).questions[0].labels).value
        py_ok = True
    except (SecError, IndexError):
        py_h, py_ok = None, False
    try:
        rs_h = nat.validate_dns_query(pkt, expand_budget=4096)
        rs_ok = True
    except SeclangNativeError:
        rs_h, rs_ok = None, False
    assert py_ok == rs_ok and py_h == rs_h, f"DIVERGENCE case {i}: py=({py_ok},{py_h}) rs=({rs_ok},{rs_h})"
    agree += 1
# Verify mutable bytearray is rejected
try:
    nat.validate_dns_query(bytearray(corpus[0]))
    raise AssertionError("bytearray should fail")
except TypeError:
    pass
print(f"DIFF PARITY + CTYPES PASS: {agree}/{len(corpus)} exact matches, bytearray rejected")
PY

echo "=== 8. FLAGSHIP PCAP TRIAGE CLI TEST ==="
python3 - << 'PY'
import struct
from pathlib import Path
def eth_ipv4_udp(payload, sport=12345, dport=53):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
    return b"\xff"*6 + b"\x11"*6 + struct.pack("!H", 0x0800) + ip + udp
def eth_ipv4_tcp(payload, sport=12345, dport=80):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 0x50, 0x18, 4096, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
    return b"\xff"*6 + b"\x11"*6 + struct.pack("!H", 0x0800) + ip + tcp

p1 = eth_ipv4_udp(struct.pack("!HHHHHH", 1, 0x0120, 1, 0, 0, 0) + b"\x07example\x03com\x00\x00\x01\x00\x01")
p2 = eth_ipv4_udp(struct.pack("!HHHHHH", 2, 0x0120, 1, 0, 0, 0) + b"\x0d-f/etc/passwd\x00\x00\x01\x00\x01")
p3 = eth_ipv4_tcp(b"GET /bad\x1b[31m\u202e HTTP/1.1\r\nHost: a\r\n\r\n")
out = bytearray(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
for ts, p in enumerate((p1, p2, p3), 1):
    out.extend(struct.pack("<IIII", ts, 0, len(p), len(p)) + p)
Path("/tmp/sample_triage.pcap").write_bytes(out)
PY
/tmp/seclang-target/release/seclang triage /tmp/sample_triage.pcap

echo "=== 9. FULL-VALIDATION C11 -O3 DNS BENCHMARK (WITH HEADER/BITMAP/BUDGET) ==="
cat > /tmp/dns_c_full.c << 'EOF'
#define _POSIX_C_SOURCE 199309L
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
static int dns_full(const uint8_t *m, size_t n, int64_t budget) {
    if (n < 12 || n > 512) return -1;
    uint16_t qd = (uint16_t)((m[4] << 8) | m[5]);
    if (qd == 0) return -1;
    uint8_t bm[512]; memset(bm, 0, n);
    size_t p = 12, run = 12, wire = 1;
    for (;;) {
        if (p >= n) return -1;
        uint8_t k = m[p] >> 6;
        if (k == 0) {
            uint8_t l = m[p] & 63;
            bm[p] = 1;
            if (l == 0) { budget -= 1; if (budget < 0) return -1; return (int)(p + 1); }
            if (p + 1 + l > n) return -1;
            wire += l + 1; budget -= l + 1;
            if (wire > 255 || budget < 0) return -1;
            p += 1 + l;
        } else if (k == 3) {
            if (p + 1 >= n) return -1;
            size_t off = (((size_t)(m[p] & 63)) << 8) | m[p + 1];
            if (off < 12 || off >= run || !bm[off]) return -1;
            p = run = off;
        } else return -1;
    }
}
int main(void) {
    const uint8_t pkt[] = {0x12,0x34,0x01,0x20,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
    const int ITERS = 5000000;
    volatile int sink = 0;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < ITERS; i++) sink += dns_full(pkt, sizeof(pkt), 4096);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double s = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) * 1e-9;
    printf("{\"c11_o3_full_dns_iters\": %d, \"pps\": %.1f, \"ns_per_op\": %.2f, \"sink\": %d}\n", ITERS, ITERS/s, (s/ITERS)*1e9, sink);
    return 0;
}
EOF
gcc -O3 -std=c11 -Wall -Wextra -Werror /tmp/dns_c_full.c -o /tmp/dns_c_full
/tmp/dns_c_full

echo "=== 10. CHECK FMT + IAM POLICY JSON ==="
/tmp/seclang-target/release/seclang fmt specs/dns.sec | wc -l
python3 -m json.tool docs/aws_iam_policy_level45.json >/dev/null && echo "IAM POLICY JSON VALID"
echo "=== DONE ==="
