from __future__ import annotations
from typing import Tuple
from ..primitives.sym_enc import aes_ctr_encrypt, aes_ctr_decrypt
from ..primitives.mac import hmac_sha256, verify_hmac_sha256

def em_enc(kE: bytes, kM: bytes, m: bytes) -> tuple[bytes, bytes, bytes]:
    nonce, c = aes_ctr_encrypt(kE, m)
    tag = hmac_sha256(kM, m)
    return nonce, c, tag

def em_dec(kE: bytes, kM: bytes, nonce: bytes, c: bytes, tag: bytes) -> bytes:
    m = aes_ctr_decrypt(kE, nonce, c)
    if not verify_hmac_sha256(kM, m, tag):
        raise ValueError("INVALID_TAG")
    return m

