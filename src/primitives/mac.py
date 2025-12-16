from __future__ import annotations
import hmac, hashlib
from typing import Optional
from .. import util

def hmac_sha256(k: bytes, data: bytes) -> bytes:
    return hmac.new(k, data, hashlib.sha256).digest()

def verify_hmac_sha256(k: bytes, data: bytes, tag: bytes) -> bool:
    t = hmac_sha256(k, data)
    return util.ct_compare(t, tag)
