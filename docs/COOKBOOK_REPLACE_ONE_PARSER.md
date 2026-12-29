# Cookbook: Replace One Hostile Parser in Python or C (Zero Rewrite)

This guide shows how to drop `seclang-rs` into an existing Python or C project in under 5 minutes without rewriting your host application.

## 1. Build the zero-dependency native shared library
```bash
cd seclang-rs
cargo build --release -p seclang-runtime
# Output: target/release/libseclang_runtime.so (Linux)
```

## 2. Drop into an existing Python tool (via `ctypes`)
```python
from pathlib import Path
import sys
sys.path.insert(0, "seclang-rs/bindings/python")
from seclang_native import SeclangNative, SeclangNativeError

sec = SeclangNative("target/release/libseclang_runtime.so")
try:
    host = sec.validate_dns_query(raw_udp_bytes, expand_budget=4096)
    # Safe RFC 1123 ASCII hostname: blocks compression loops, mid-label spoofs,
    # header jumps, compression bombs, and `-f`/`@`/`+` option injection.
except SeclangNativeError as exc:
    log_dropped_packet(str(exc))
```
- Immutable `bytes` only (`bytearray` is rejected to prevent concurrent mutation races).
- Panics inside Rust are trapped with `std::panic::catch_unwind` (never unwind across `extern "C"`).

## 3. Drop into an existing C11 / C++17 tool
Include `dist_c/seclang_gen.h`, link `-lseclang_runtime`, and **always** call `seclang_free_buf(out)` (never `free()`):
```c
SecBuf out = {0, 0, 0};
int32_t rc = seclang_dns_validate_query(pkt, pkt_len, 4096, &out);
if (rc == 0) {
    /* use out.ptr[0..out.len] */
    seclang_free_buf(out);
}
```
Return codes: `0` = valid, `-1` = null argument, `-2` = rejected hostile/malformed input, `-99` = trapped panic.

## 4. Triage a PCAP directly (no `libpcap` C code)
```bash
seclang triage capture.pcap
```
Emits sanitized NDJSON (`LogSafeText` strips ANSI, CRLF, and Trojan Source bidi overrides).
