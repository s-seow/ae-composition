from __future__ import annotations
import argparse, sys
from typing import Tuple
from ..schemes.mte import mte_enc, mte_dec_bad
from src import util

# Oracle exposes whether padding was valid, separately from MAC validity
def oracle(kE: bytes, kM: bytes, iv: bytes, c: bytes) -> bool:
    try:
        _ = mte_dec_bad(kE, kM, iv, c)
    except ValueError as e:
        #if value returns True means padding valid
        return str(e) != "BAD_PADDING"
    return True

def recover_block(prev: bytes, block: bytes, ask) -> bytes:
    BS = 16
    recovered = bytearray(BS)
    prefix = bytearray(prev)
    for pad in range(1, BS + 1):
        i = BS - pad
        for j in range(i+1, BS):
            prefix[j] = prev[j] ^ recovered[j] ^ pad
        #bruteforce current byte
        #if correct padding, then it will continue
        found = False
        for guess in range(256):
            prefix[i] = guess
            if ask(bytes(prefix), block):
                recovered[i] = guess ^ prev[i] ^ pad
                found = True
                break
        if not found:
            raise RuntimeError(f"Failed to recover byte at position {i}")
    return bytes(recovered)

def cbc_padding_oracle_recover(kE: bytes, kM: bytes, iv: bytes, c: bytes) -> bytes:
    BS = 16
    if len(c) % BS != 0:
        raise ValueError("Ciphertext not multiple of block size")
    blocks = [iv] + [c[i:i+BS] for i in range(0, len(c), BS)]
    out = bytearray()
    def ask(pprime: bytes, blk: bytes) -> bool:
        return oracle(kE, kM, pprime, blk)
    for b in range(1, len(blocks)):
        pt_block = recover_block(blocks[b-1], blocks[b], ask)
        out += pt_block
    return bytes(out)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--message", type=str, default="Schaun ma")
    args = ap.parse_args()
    kE = util.randbytes(32); kM = util.randbytes(32)
    iv, c = mte_enc(kE, kM, args.message.encode("utf-8"))
    print(f"Target ciphertext blocks: {len(c)//16}")
    pt = cbc_padding_oracle_recover(kE, kM, iv, c)
    #Remove padding
    pad = pt[-1]
    if 1 <= pad <= 16 and pt.endswith(bytes([pad])*pad):
        pt = pt[:-pad]
    print("Recovered plaintext (may include MAC at the end if long enough):")
    print(pt)

if __name__ == "__main__":
    main()
