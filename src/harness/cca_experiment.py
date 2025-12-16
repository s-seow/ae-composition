from __future__ import annotations
import argparse, secrets
from ..schemes.etm import etm_enc, etm_dec
from ..schemes.em import em_enc
from src import util

def etm_cca_trial(kE, kM):
    m0 = b"A"*32; m1 = b"B"*32
    b = secrets.randbelow(2)
    n,c,t = etm_enc(kE,kM, m0 if b==0 else m1)
    try:
        _ = etm_dec(kE, kM, n, bytes([c[0]^1])+c[1:], t)
    except Exception:
        pass

    guess = secrets.randbelow(2)
    return int(guess == b)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=50000)
    
    args = ap.parse_args()
    kE = util.randbytes(32); kM = util.randbytes(32)
    wins = sum(etm_cca_trial(kE, kM) for _ in range(args.trials))
    print(f"EtM CCA success (baseline ~0.5): {wins/args.trials:.4f}")

if __name__ == "__main__":
    main()
