/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Auto-generated C ABI header by WIMP (v0.3.0-alpha.1) from `specs\dns.wimp`.
 * Source: https://github.com/DheelepN/wimp (MIT OR Apache-2.0)
 *
 * SAFETY CONTRACT:
 * - Pass immutable input buffers only (do not mutate concurrently).
 * - Always release returned SecBuf values with wimp_free_buf(), never free().
 * - Return codes: 0 = OK, -1 = null arg, -2 = rejected input, -99 = trapped panic.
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
    const uint8_t *data,
    size_t len,
    int64_t expand_budget,
    SecBuf *out
);

void wimp_free_buf(SecBuf buf);

#ifdef __cplusplus
}
#endif

#endif /* WIMP_GEN_H */
