from __future__ import annotations
from ..schemes.etm import etm_enc, etm_dec
from ..schemes.em import em_enc, em_dec
from src import util

def try_forgery_etm():
    kE = util.randbytes(32); kM = util.randbytes(32)
    n,c,t = etm_enc(kE,kM,b"hello world")
    c2 = bytes([c[0]^1])+c[1:]
    try:
        _ = etm_dec(kE,kM,n,c2,t)
        return False #only if forgery succeds
    except Exception:
        return True

def try_forgery_em():
    kE = util.randbytes(32); kM = util.randbytes(32)
    n,c,t = em_enc(kE,kM,b"hello world")
    c2 = bytes([c[0]^1])+c[1:]
    try:
        _ = em_dec(kE,kM,n,c2,t)
        return False
    except Exception:
        return True

def main():
    print("EtM forgery blocked:", try_forgery_etm())
    print("E&M forgery blocked:", try_forgery_em())

if __name__ == "__main__":
    main()
