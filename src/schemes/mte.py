from __future__ import annotations
from typing import Tuple
from ..primitives.sym_enc import aes_cbc_pkcs7_encrypt, aes_cbc_pkcs7_decrypt
from ..primitives.mac import hmac_sha256, verify_hmac_sha256
from src import util

#Encrypt m and Mac(m) under CBC+PKCS7
def mte_enc(kE: bytes, kM: bytes, m: bytes) -> tuple[bytes, bytes]:
    t = hmac_sha256(kM, m)
    iv, c = aes_cbc_pkcs7_encrypt(kE, m + t)
    return iv, c

def mte_dec_bad(kE: bytes, kM: bytes, iv: bytes, c: bytes) -> bytes:
    try:
        pt = aes_cbc_pkcs7_decrypt(kE, iv, c)  
    except Exception:
        raise ValueError("BAD_PADDING")
    if len(pt) < 32:
        raise ValueError("BAD_MAC")
    m, t = pt[:-32], pt[-32:]
    if not verify_hmac_sha256(kM, m, t):
        raise ValueError("BAD_MAC")
    return m


def mte_dec_fixed(kE: bytes, kM: bytes, iv: bytes, c: bytes) -> bytes:
    ok = True
    pt = b""
    try:
        pt = aes_cbc_pkcs7_decrypt(kE, iv, c)
    except Exception:
        ok = False

    if len(pt) >= 32:
        m, t = pt[:-32], pt[-32:]
        ok = ok and verify_hmac_sha256(kM, m, t)
    else:
        dummy = b"\x00"*32
        _ = util.ct_compare(dummy, dummy)
        ok = False
    if not ok:
        raise ValueError("DECRYPTION_FAILED")
    return m
