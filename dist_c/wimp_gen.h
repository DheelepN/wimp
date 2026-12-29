/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Generated natively by WIMP (wimp-rs v0.2.0-alpha.1) for `dns`.
 * Strict C11 and C++17 clean (-Wall -Wextra -Werror).
 * Packets: 3 | Functions: 1
 * Audited capabilities: reveal=0, unsafe=0, exec=1, ffi=0
 */
#ifndef WIMP_GEN_H
#define WIMP_GEN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SecBuf {
    uint8_t *ptr;
    size_t len;
    size_t cap;
} SecBuf;

int32_t wimp_dns_validate_query(
    const uint8_t *ptr,
    size_t len,
    size_t expand_budget,
    SecBuf *out
);

void wimp_free_buf(SecBuf buf);

#ifdef __cplusplus
}
#endif

#endif /* WIMP_GEN_H */
