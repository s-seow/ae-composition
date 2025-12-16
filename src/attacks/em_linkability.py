from __future__ import annotations
import os, argparse, secrets
from ..schemes.em import em_enc, em_dec
from src import util

def trial(kE: bytes, kM: bytes) -> int:
    #1. adversary pick messages
    m0 = b"CLASSIFIED: budget=42"
    m1 = b"CLASSIFIED: budget=43"

    #2. pre-query for m0 encryption
    n0, c0, t0 = em_enc(kE, kM, m0)
    
    #3. challenge: choose either m0 or m1
    b = secrets.randbelow(2)
    if b == 0:
        n, c, t = em_enc(kE, kM, m0)
    else:
        n, c, t = em_enc(kE, kM, m1)
    #compare tags
    guess = 0 if t == t0 else 1
    return int(guess == b)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=20000)
    args = ap.parse_args()
    kE = util.randbytes(32); kM = util.randbytes(32)
    wins = sum(trial(kE, kM) for _ in range(args.trials))
    rate = wins / args.trials
    print(f"E&M CPA distinguishing success over {args.trials} trials: {rate:.4f} (baseline 0.5)")

if __name__ == "__main__":
    main()
