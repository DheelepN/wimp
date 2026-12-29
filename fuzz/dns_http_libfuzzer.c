// SPDX-License-Identifier: MIT OR Apache-2.0
// Coverage-guided libFuzzer harness for WIMP native runtime C ABI
// (`wimp_dns_validate_query` + `wimp_parse_json` + `wimp_free_buf`).
#include <stddef.h>
#include <stdint.h>

typedef struct SecBuf {
    uint8_t *ptr;
    size_t len;
    size_t cap;
} SecBuf;

int32_t wimp_dns_validate_query(const uint8_t *ptr, size_t len, size_t budget, SecBuf *out);
int32_t wimp_parse_json(const uint8_t *pp, size_t pl, const uint8_t *dp, size_t dl, SecBuf *out);
void wimp_free_buf(SecBuf buf);

static const char *PROTOS[] = {
    "dns", "http1", "tls", "eth", "ipv4", "ipv6", "tcp", "udp",
    "icmp", "arp", "dhcp", "ntp", "bgp", "ssh", "smb2", "quic",
    "http2", "modbus", "dnp3", "mqtt", "elf64", "pe", "zip", "asn1",
    "pcap", "pcapng",
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }
    SecBuf out = {0, 0, 0};
    if (wimp_dns_validate_query(data, size, 4096, &out) == 0) {
        wimp_free_buf(out);
    }
    const char *proto = PROTOS[data[0] % (sizeof(PROTOS) / sizeof(PROTOS[0]))];
    size_t plen = 0;
    while (proto[plen] != '\0') {
        plen++;
    }
    SecBuf jout = {0, 0, 0};
    if (wimp_parse_json((const uint8_t *)proto, plen, data + 1, size - 1, &jout) == 0) {
        wimp_free_buf(jout);
    }
    return 0;
}
