# SPDX-License-Identifier: MIT OR Apache-2.0
"""Generated natively by WIMP (wimp-rs v0.2.0-alpha.1) for `dns`.
Packets: 3 | Functions: 1
"""
from __future__ import annotations

import ctypes


class SecBuf(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("len", ctypes.c_size_t),
        ("cap", ctypes.c_size_t),
    ]


class WimpGeneratedError(ValueError):
    """Raised when hostile or malformed wire bytes are rejected."""


class WimpNative:
    def __init__(self, lib_path: str) -> None:
        self._lib = ctypes.CDLL(lib_path)
        self._lib.wimp_dns_validate_query.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.POINTER(SecBuf),
        ]
        self._lib.wimp_dns_validate_query.restype = ctypes.c_int32
        self._lib.wimp_free_buf.argtypes = [SecBuf]
        self._lib.wimp_free_buf.restype = None

    def validate_dns_query(self, raw: bytes, expand_budget: int = 4096) -> str:
        if type(raw) is not bytes:
            raise TypeError("immutable bytes required (bytearray rejected)")
        out = SecBuf()
        rc = self._lib.wimp_dns_validate_query(raw, len(raw), expand_budget, ctypes.byref(out))
        if rc != 0:
            raise WimpGeneratedError(f"rejected DNS packet (rc={rc})")
        try:
            return ctypes.string_at(out.ptr, out.len).decode("ascii")
        finally:
            self._lib.wimp_free_buf(out)
