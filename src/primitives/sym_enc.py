from __future__ import annotations
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
from typing import Tuple
from .. import util

AES_BLOCK = 16

def aes_ctr_encrypt(k: bytes, m: bytes) -> Tuple[bytes, bytes]:
    nonce = util.randbytes(AES_BLOCK)  #generate random 16 bit nonce
    cipher = Cipher(algorithms.AES(k), modes.CTR(nonce), backend=default_backend())
    enc = cipher.encryptor()
    c = enc.update(m) + enc.finalize()
    return nonce, c

def aes_ctr_decrypt(k: bytes, nonce: bytes, c: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(k), modes.CTR(nonce), backend=default_backend())
    dec = cipher.decryptor()
    return dec.update(c) + dec.finalize()

def aes_cbc_pkcs7_encrypt(k: bytes, m: bytes) -> Tuple[bytes, bytes]:
    iv = util.randbytes(AES_BLOCK)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(m) + padder.finalize()
    cipher = Cipher(algorithms.AES(k), modes.CBC(iv), backend=default_backend())
    enc = cipher.encryptor()
    c = enc.update(padded) + enc.finalize()
    return iv, c

def aes_cbc_pkcs7_decrypt(k: bytes, iv: bytes, c: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(k), modes.CBC(iv), backend=default_backend())
    dec = cipher.decryptor()
    padded = dec.update(c) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()
