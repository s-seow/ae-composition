from __future__ import annotations
import os, hmac, hashlib
from typing import Tuple

def randbytes(n: int) -> bytes:
    return os.urandom(n)

def ct_compare(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)

def hkdf_like(key: bytes, ctx: bytes, outlen: int = 32) -> bytes:
    """Trivial KDF (HMAC-SHA256) for key separation demo; not a full HKDF.

    Returns HMAC(key, ctx)[:outlen]."""
    return hmac.new(key, ctx, hashlib.sha256).digest()[:outlen]
