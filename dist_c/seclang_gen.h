/* Auto-generated C ABI header by seclang v0.1 from `specs\dns.sec`.
 *
 * SAFETY CONTRACT:
 * - Pass immutable input buffers only (do not mutate concurrently).
 * - Always release returned SecBuf values with seclang_free_buf(), never free().
 * - Return codes: 0 = OK, -1 = null arg, -2 = rejected input, -99 = trapped panic.
 */
#ifndef SECLANG_GEN_H
#define SECLANG_GEN_H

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

int32_t seclang_dns_validate_query(
    const uint8_t *data,
    size_t len,
    int64_t expand_budget,
    SecBuf *out
);

void seclang_free_buf(SecBuf buf);

#ifdef __cplusplus
}
#endif

#endif /* SECLANG_GEN_H */
