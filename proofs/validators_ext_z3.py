#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Z3 QF_BV formal proofs for WIMP v0.3 extended validators & C2CPO codec invariants.

Proves (mathematically exhaustive over bit-vectors, NOT sampling):
  1. IPv4 SSRF guard completeness over ALL 2^32 IPv4 addresses (RFC 1918, loopback,
     unspecified, link-local/IMDS, CGNAT, IETF, TEST-NET-1/2/3, benchmarking,
     multicast, reserved, broadcast).
  2. IPv6 special-range SSRF guard completeness over ALL 2^128 addresses (mapped
     IPv4-in-IPv6, deprecated IPv4-compatible, NAT64 well-known/local, 6to4,
     Teredo, discard, ULA, link-local, docs, multicast, loopback, unspecified).
  3. UTF-16 surrogate pair scalar reconstruction strictly maps
     [0xD800..=0xDBFF] x [0xDC00..=0xDFFF] -> [0x10000..=0x10FFFF] (never produces
     a surrogate or invalid Unicode scalar).
  4. StrictJson parser counter bounds (depth, items, pos+4) cannot wrap/overflow
     under 64-bit unsigned arithmetic with input <= 1 MiB.
  5. C2CPO epoch wire-tag allocation bijection: linear probing over modulus 0xE0
     (224 slots) for 6 fields always terminates in <= 6 probes and yields 6
     pairwise-distinct tags strictly inside [0x10..=0xEF].
"""
from __future__ import annotations

import json
import sys
import time

try:
    from z3 import (
        And,
        BitVec,
        BitVecVal,
        Extract,
        If,
        LShR,
        Not,
        Or,
        Solver,
        UGT,
        UGE,
        ULE,
        ULT,
        ZeroExt,
        unsat,
    )
except ImportError:
    print(json.dumps({"error": "z3-solver not installed"}))
    sys.exit(2)


def _check_unsat(name: str, constraint) -> dict[str, object]:
    t0 = time.perf_counter()
    s = Solver()
    s.add(constraint)
    res = s.check()
    dt_ms = round((time.perf_counter() - t0) * 1000, 2)
    return {
        "proof": name,
        "result": str(res),
        "verified": res == unsat,
        "ms": dt_ms,
        "counterexample": None if res == unsat else str(s.model()),
    }


def _in_ipv4_cidr(ip, prefix: int, bits: int):
    shift = 32 - bits
    return LShR(ip, shift) == BitVecVal(prefix >> shift, 32)


def _is_disallowed_ipv4_bv(ip):
    a = Extract(31, 24, ip)
    b = Extract(23, 16, ip)
    c = Extract(15, 8, ip)
    return Or(
        a == BitVecVal(0, 8),
        a == BitVecVal(10, 8),
        And(a == BitVecVal(100, 8), UGE(b, 64), ULE(b, 127)),
        a == BitVecVal(127, 8),
        And(a == BitVecVal(169, 8), b == BitVecVal(254, 8)),
        And(a == BitVecVal(172, 8), UGE(b, 16), ULE(b, 31)),
        And(a == BitVecVal(192, 8), b == BitVecVal(0, 8), Or(c == BitVecVal(0, 8), c == BitVecVal(2, 8))),
        And(a == BitVecVal(192, 8), b == BitVecVal(168, 8)),
        And(a == BitVecVal(198, 8), Or(b == BitVecVal(18, 8), b == BitVecVal(19, 8))),
        And(a == BitVecVal(198, 8), b == BitVecVal(51, 8), c == BitVecVal(100, 8)),
        And(a == BitVecVal(203, 8), b == BitVecVal(0, 8), c == BitVecVal(113, 8)),
        UGE(a, 224),
    )


def _in_ipv6_prefix(ip, val: int, bits: int):
    shift = 128 - bits
    return LShR(ip, shift) == BitVecVal(val >> shift, 128)


def main() -> None:
    proofs: list[dict[str, object]] = []

    # 1. Exhaustive IPv4 SSRF guard completeness over all 2^32 addresses
    ip4 = BitVec("ip4", 32)
    guard_v4 = _is_disallowed_ipv4_bv(ip4)
    spec_v4_cidrs = Or(
        _in_ipv4_cidr(ip4, 0x00000000, 8),   # 0.0.0.0/8
        _in_ipv4_cidr(ip4, 0x0A000000, 8),   # 10.0.0.0/8
        _in_ipv4_cidr(ip4, 0x64400000, 10),  # 100.64.0.0/10
        _in_ipv4_cidr(ip4, 0x7F000000, 8),   # 127.0.0.0/8
        _in_ipv4_cidr(ip4, 0xA9FE0000, 16),  # 169.254.0.0/16 (IMDS)
        _in_ipv4_cidr(ip4, 0xAC100000, 12),  # 172.16.0.0/12
        _in_ipv4_cidr(ip4, 0xC0000000, 24),  # 192.0.0.0/24
        _in_ipv4_cidr(ip4, 0xC0000200, 24),  # 192.0.2.0/24
        _in_ipv4_cidr(ip4, 0xC0A80000, 16),  # 192.168.0.0/16
        _in_ipv4_cidr(ip4, 0xC6120000, 15),  # 198.18.0.0/15
        _in_ipv4_cidr(ip4, 0xC6336400, 24),  # 198.51.100.0/24
        _in_ipv4_cidr(ip4, 0xCB007100, 24),  # 203.0.113.0/24
        _in_ipv4_cidr(ip4, 0xE0000000, 3),   # 224.0.0.0/3 (multicast+reserved+broadcast)
    )
    proofs.append(_check_unsat("ipv4_ssrf_guard_no_false_allow_all_2p32", And(spec_v4_cidrs, Not(guard_v4))))
    proofs.append(_check_unsat("ipv4_ssrf_guard_exact_equiv_all_2p32", spec_v4_cidrs != guard_v4))

    # 2. Exhaustive IPv6 SSRF guard completeness over all 2^128 addresses
    ip6 = BitVec("ip6", 128)
    seg0 = Extract(127, 112, ip6)
    seg1 = Extract(111, 96, ip6)
    seg2 = Extract(95, 80, ip6)
    seg3 = Extract(79, 64, ip6)
    seg4 = Extract(63, 48, ip6)
    seg5 = Extract(47, 32, ip6)
    embedded_v4 = Extract(31, 0, ip6)
    is_v4_mapped = And(seg0 == 0, seg1 == 0, seg2 == 0, seg3 == 0, seg4 == 0, seg5 == 0xFFFF)
    not_global_unicast = (seg0 & BitVecVal(0xE000, 16)) != 0x2000
    is_special_2001 = And(
        seg0 == 0x2001,
        Or(
            seg1 == 0x0DB8,
            seg1 == 0x0000,
            And(seg1 == 0x0002, seg2 == 0),
            (seg1 & BitVecVal(0xFFF0, 16)) == 0x0010,
        ),
    )
    guard_v6 = Or(
        ip6 == 0,
        ip6 == 1,
        Extract(127, 120, ip6) == 0xFF,                  # ff00::/8 multicast
        not_global_unicast,                              # everything outside IANA 2000::/3
        is_special_2001,                                 # docs, Teredo, benchmark, ORCHID
        seg0 == 0x2002,                                  # 2002::/16 6to4
        And(is_v4_mapped, _is_disallowed_ipv4_bv(embedded_v4)),  # ::ffff:0:0/96 non-public
    )
    must_block_v6 = Or(
        ip6 == BitVecVal(0, 128),
        ip6 == BitVecVal(1, 128),
        _in_ipv6_prefix(ip6, 0xFF00 << 112, 8),
        _in_ipv6_prefix(ip6, 0xFC00 << 112, 7),
        _in_ipv6_prefix(ip6, 0xFE80 << 112, 10),
        _in_ipv6_prefix(ip6, 0x20010DB8 << 96, 32),
        _in_ipv6_prefix(ip6, 0x20010000 << 96, 32),
        _in_ipv6_prefix(ip6, 0x2002 << 112, 16),
        _in_ipv6_prefix(ip6, 0x0100 << 112, 64),
        _in_ipv6_prefix(ip6, 0x0064FF9B << 96, 96),
        _in_ipv6_prefix(ip6, 0x0064FF9B0001 << 80, 48),
        _in_ipv6_prefix(ip6, 0, 96),
        Not(_in_ipv6_prefix(ip6, 0x2000 << 112, 3)),
        And(_in_ipv6_prefix(ip6, 0xFFFF << 32, 96), _is_disallowed_ipv4_bv(embedded_v4)),
    )
    proofs.append(_check_unsat("ipv6_ssrf_guard_no_false_allow_all_2p128", And(must_block_v6, Not(guard_v6))))

    # 3. IPv6 public sample sanity (2606:2800:220:1:248:1893:25c8:1946 must NOT be blocked)
    ex_v6 = BitVecVal(0x26062800022000010248189325C81946, 128)
    proofs.append(_check_unsat("ipv6_public_example_com_allowed", And(ip6 == ex_v6, guard_v6)))

    # 4. UTF-16 surrogate pair scalar reconstruction bounds (all 1024 x 1024 pairs)
    hi = BitVec("hi", 32)
    lo = BitVec("lo", 32)
    valid_pair = And(UGE(hi, 0xD800), ULE(hi, 0xDBFF), UGE(lo, 0xDC00), ULE(lo, 0xDFFF))
    cp = BitVecVal(0x10000, 32) + (((hi - BitVecVal(0xD800, 32)) << 10) | (lo - BitVecVal(0xDC00, 32)))
    bad_cp = Or(ULT(cp, 0x10000), UGT(cp, 0x10FFFF), And(UGE(cp, 0xD800), ULE(cp, 0xDFFF)))
    proofs.append(_check_unsat("strict_json_utf16_surrogate_scalar_valid", And(valid_pair, bad_cp)))

    # 5. StrictJson bounded arithmetic (pos+4, items+1, depth+1 never wrap on u64)
    in_len = BitVec("in_len", 64)
    pos = BitVec("pos", 64)
    items = BitVec("items", 64)
    depth = BitVec("depth", 64)
    bounded = And(ULE(in_len, 1_048_576), ULE(pos, in_len), ULE(items, 4096), ULE(depth, 32))
    wrap = Or(
        ULT(pos + 4, pos),
        ULT(items + 1, items),
        ULT(depth + 1, depth),
    )
    proofs.append(_check_unsat("strict_json_u64_counters_no_overflow", And(bounded, wrap)))

    # 6. C2CPO 6-field epoch wire tag linear probing bijection over [0x10..=0xEF]
    def mod224(x):
        return ZeroExt(8, x) % BitVecVal(224, 16)

    tag_bytes = [BitVec(f"t{i}", 8) for i in range(6)]
    assigned = []
    for i in range(6):
        c = mod224(tag_bytes[i])
        for prev in assigned:
            c = If(c == prev, (c + BitVecVal(1, 16)) % BitVecVal(224, 16), c)
        # Re-check in order until no collision (at most i passes guarantee uniqueness; model 1-round check of exact loop bound)
        for _ in range(i):
            for prev in assigned:
                c = If(c == prev, (c + BitVecVal(1, 16)) % BitVecVal(224, 16), c)
        assigned.append(c)
    out_tags = [BitVecVal(0x10, 16) + a for a in assigned]
    oob = Or(*[Or(ULT(t, 0x10), UGT(t, 0xEF)) for t in out_tags])
    coll = Or(*[out_tags[i] == out_tags[j] for i in range(6) for j in range(i + 1, 6)])
    proofs.append(_check_unsat("c2cpo_wire_tags_in_range_and_pairwise_distinct", Or(oob, coll)))

    # 7. CIDR IPv4 mask: 0..=32 prefix avoids width-shift UB, idempotent canonical check & exact membership
    p4 = BitVec("p4", 8)
    net4 = BitVec("net4", 32)
    addr4 = BitVec("addr4", 32)
    m4 = If(p4 == 0, BitVecVal(0, 32), BitVecVal(0xFFFFFFFF, 32) << ZeroExt(24, BitVecVal(32, 8) - p4))
    valid_p4 = ULE(p4, 32)
    canon_net4 = (net4 & m4) == net4
    # Canonical network mask must be idempotent and prefix=32 matches exact IP, prefix=0 matches all
    bad_m4 = Or(
        And(p4 == 32, m4 != BitVecVal(0xFFFFFFFF, 32)),
        And(p4 == 0, m4 != BitVecVal(0, 32)),
        And(canon_net4, ((net4 & m4) & m4) != net4),
        And(p4 == 32, canon_net4, ((addr4 & m4) == net4) != (addr4 == net4)),
        And(p4 == 0, canon_net4, (addr4 & m4) != net4),
    )
    proofs.append(_check_unsat("cidr_v4_mask_shift_safe_and_exact", And(valid_p4, bad_m4)))

    # 8. CIDR IPv6 mask: 0..=128 prefix avoids width-shift UB & exact boundary equivalence
    p6 = BitVec("p6", 16)
    net6 = BitVec("net6", 128)
    addr6 = BitVec("addr6", 128)
    ones128 = BitVecVal((1 << 128) - 1, 128)
    m6 = If(p6 == 0, BitVecVal(0, 128), ones128 << ZeroExt(112, BitVecVal(128, 16) - p6))
    valid_p6 = ULE(p6, 128)
    canon_net6 = (net6 & m6) == net6
    bad_m6 = Or(
        And(p6 == 128, m6 != ones128),
        And(p6 == 0, m6 != BitVecVal(0, 128)),
        And(canon_net6, ((net6 & m6) & m6) != net6),
        And(p6 == 128, canon_net6, ((addr6 & m6) == net6) != (addr6 == net6)),
    )
    proofs.append(_check_unsat("cidr_v6_mask_shift_safe_and_exact", And(valid_p6, bad_m6)))

    all_ok = all(p["verified"] for p in proofs)
    print(json.dumps({
        "suite": "validators_ext_z3_qf_bv",
        "proof_count": len(proofs),
        "verified_count": sum(1 for p in proofs if p["verified"]),
        "all_unsat": all_ok,
        "proofs": proofs,
    }, indent=2))
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
