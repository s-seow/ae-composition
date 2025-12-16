from __future__ import annotations
from typing import Tuple, Optional
from ..primitives.sym_enc import aes_ctr_encrypt, aes_ctr_decrypt
from ..primitives.mac import hmac_sha256, verify_hmac_sha256

'''
kE - encryption key
kM - mac key
m - plaintext
aad - additional authenticated data (not being used)
'''
def etm_enc(kE: bytes, kM: bytes, m: bytes, aad: bytes=b"") -> Tuple[bytes, bytes, bytes]:

    nonce, c = aes_ctr_encrypt(kE, m) #1.get nonce and encrypt for cipher text

    tag = hmac_sha256(kM, nonce + c + aad) #2.get tag
    return nonce, c, tag

def etm_dec(kE: bytes, kM: bytes, nonce: bytes, c: bytes, tag: bytes, aad: bytes=b"") -> bytes:
    if not verify_hmac_sha256(kM, nonce + c + aad, tag):
        raise ValueError("INVALID")
    return aes_ctr_decrypt(kE, nonce, c)

# mac is generated from encrypted data in step 1
# if the ciphertext is tampered with, the tag will not match (invalid mac)
# assures non tampering

