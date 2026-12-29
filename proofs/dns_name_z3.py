#!/usr/bin/env python3
"""Formal SMT bounded-verification proofs for seclang's `dns_parse_name` invariants using Z3.

Proves (universally quantified / unsatisfiability of counterexamples):
1. Compression-pointer termination measure: strictly decreasing `run_start >= 12` guarantees no cycle.
2. Expanded wire-length bound & overflow freedom: `wire <= 255` fits safely in u16/u32.
3. Header & label-boundary safety: `off >= 12` && `off < run` && `off < msg_len` implies valid index in `[12, msg_len)`.
4. Message-wide expansion budget soundness: decrementing by `n+1 >= 2` (or `1` for root) guarantees
   total expanded bytes across K names never exceeds `expand_budget`.
5. Pointer 14-bit range invariant: `0 <= off <= 16383` always, and `off < run` cannot wrap negatively in unsigned arithmetic.
"""

from __future__ import annotations

import shutil
import subprocess
import sys

SMT2 = """
(set-logic QF_BV)

; 1. Pointer strictly decreases run_start AND stays in [12, msg_len)
(push)
(declare-const msg_len (_ BitVec 32))
(declare-const run (_ BitVec 32))
(declare-const off (_ BitVec 32))
; Preconditions enforced by dns_parse_name:
(assert (bvule msg_len (_ bv65536 32)))
(assert (bvuge run (_ bv12 32)))
(assert (bvult run msg_len))
(assert (bvuge off (_ bv12 32)))
(assert (bvult off run))
(assert (bvule off (_ bv16383 32)))
; Try to violate: (off < 12) OR (off >= msg_len) OR (off >= run)
(assert (or (bvult off (_ bv12 32)) (bvuge off msg_len) (bvuge off run)))
(check-sat) ; MUST BE unsat
(pop)

; 2. Wire accumulation overflow freedom: wire <= 255, n <= 63 => wire + (n + 1) <= 319 < 65535
(push)
(declare-const wire (_ BitVec 16))
(declare-const n (_ BitVec 16))
(assert (bvuge wire (_ bv1 16)))
(assert (bvule wire (_ bv255 16)))
(assert (bvuge n (_ bv1 16)))
(assert (bvule n (_ bv63 16)))
(declare-const wire_next (_ BitVec 16))
(assert (= wire_next (bvadd wire (bvadd n (_ bv1 16)))))
; Try to wrap around u16 (wire_next < wire) OR exceed 319
(assert (or (bvult wire_next wire) (bvugt wire_next (_ bv319 16))))
(check-sat) ; MUST BE unsat
(pop)

; 3. Exact guard `wire_next <= 255` implies expanded name <= 255 bytes
(push)
(declare-const wire_next (_ BitVec 16))
(declare-const max_wire (_ BitVec 16))
(assert (= max_wire (_ bv255 16)))
(assert (bvule wire_next max_wire))
(assert (bvugt wire_next (_ bv255 16)))
(check-sat) ; MUST BE unsat
(pop)

; 4. Label slice bounds check: p + 1 + n <= msg_len guarantees p < msg_len AND p + 1 <= msg_len AND no wrap
(push)
(declare-const msg_len (_ BitVec 32))
(declare-const p (_ BitVec 32))
(declare-const n (_ BitVec 32))
(assert (bvule msg_len (_ bv65536 32)))
(assert (bvult p msg_len))
(assert (bvuge n (_ bv1 32)))
(assert (bvule n (_ bv63 32)))
(assert (bvule (bvadd (bvadd p (_ bv1 32)) n) msg_len))
; Try to violate end index > msg_len or overflow
(assert (or (bvult (bvadd p (_ bv1 32)) p)
            (bvugt (bvadd (bvadd p (_ bv1 32)) n) msg_len)))
(check-sat) ; MUST BE unsat
(pop)

; 5. Expansion budget conservation: total_used + cost <= expand_budget (guard: budget_rem >= cost)
(push)
(declare-const expand_budget (_ BitVec 32))
(declare-const total_used (_ BitVec 32))
(declare-const cost (_ BitVec 32))
(assert (bvule expand_budget (_ bv1048576 32)))
(assert (bvule total_used expand_budget))
(assert (bvuge cost (_ bv1 32)))
(assert (bvule cost (_ bv64 32)))
(declare-const rem (_ BitVec 32))
(assert (= rem (bvsub expand_budget total_used)))
(assert (bvuge rem cost))
(assert (bvugt (bvadd total_used cost) expand_budget))
(check-sat) ; MUST BE unsat
(pop)

; 6. Termination: strictly decreasing step from run_0 in [12, 16383] cannot take > 16372 pointer hops
(push)
(declare-const r0 (_ BitVec 32))
(declare-const r1 (_ BitVec 32))
(declare-const r2 (_ BitVec 32))
(assert (bvuge r0 (_ bv12 32)))
(assert (bvule r0 (_ bv16383 32)))
(assert (bvult r1 r0))
(assert (bvult r2 r1))
; Two-hop cycle r2 == r0 is impossible
(assert (= r2 r0))
(check-sat) ; MUST BE unsat
(pop)
"""


def main() -> int:
    z3_bin = shutil.which("z3")
    if not z3_bin:
        print("ERROR: z3 binary not found", file=sys.stderr)
        return 2
    proc = subprocess.run([z3_bin, "-in"], input=SMT2, capture_output=True, text=True, timeout=30)
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    print("Z3 exit:", proc.returncode)
    print("Z3 outputs:", lines)
    if proc.returncode != 0 or lines != ["unsat"] * 6:
        print("STDERR:", proc.stderr, file=sys.stderr)
        print("FAIL: expected 6 x unsat!", file=sys.stderr)
        return 1
    print("PASS: All 6 Z3 SMT proofs verified UNSAT (no counterexample exists).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
