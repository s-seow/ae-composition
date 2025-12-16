# AE Composition Lab (EtM vs MtE vs E&M)

**Goal:** Implement and empirically evaluate three ENC+MAC compositions:
- Encrypt-then-MAC (EtM) — expected to meet AE (CCA secrecy + integrity) with verify-then-decrypt.
- MAC-then-Encrypt (MtE) — fragile: distinguishable padding vs MAC errors enable a padding-oracle CCA break.
- Encrypt-and-MAC (E&M) — fails CPA confidentiality with deterministic MAC (linkability / equality leakage).

## Setup

```bash
python -m venv .venv
# On Windows: .venv\Scripts\activate

pip install --upgrade pip
pip install -r requirements.txt
```

## Requirements
- Python 3.10+
- `cryptography` library

## Quick start

### 1) Verify primitives
```bash
python -m tests.test_primitives
```

### 2) Demonstrate E&M CPA leak
```bash
python scripts/demo_em_linkability.py --trials 20000
```

### 3) Demonstrate MtE padding-oracle (CBC+PKCS7)
```bash
python scripts/demo_mte_padding_oracle.py --message "Attack at dawn"
```

### 4) EtM 
```bash
python scripts/demo_etm_secure.py --trials 50000
```

### Run **everything**:
```bash
python scripts/run_all.py
```

## Repo breakdown

### src/primitives
These contain the building blocks used by all my schemes. 

- sym_enc.py contains AES in CTR and CBC+PKCS#7 for both encryption and decryption, and nonce handling.
    - AES-CTR will use a fresh, random 16 byte nonce for each msg.
- mac.py contains HMAC-SHA256 computation and verification.

### src/schemes
These contain the 3 AE compositions that use the above primitives.
- etm.py will first compute the ciphertext with AES encryption, and then tag with HMAC. The respective deceyption will first verify the tag and then decrypt.
   - Apart from ciphertext and nonce, option to use AAD if needed.
- mte.py will first compute tag with HMAC, then encrypt with CBC+PKCS#7. To decrypt, it has to first decrypt AND unpad before checking MAC.
- em.py computes both ciphertext and tag with the same plaintext (m).

### src/attacks
These contain the 2 attacks I have chosen to exploit the 2 non AEAD schemes (non AE with asso. data), namely MtE and E&M.
1. Attack 1 is a padding oracle attack, which interacts with mte.py decrypt path and uses the CBC padding oracle to recover plaintext bytes. MTE only.
2. Attack 2 shows that comparing tags from 2 E&M ciphertexts reveals whether the plaintexts are equal! E&M only.

### src/harness
This folder contains the files that test on EtM to show how it doesn't suffer from the same vulnerabilities that MtE and E&M suffer from as seen above. CCA-style harness to show minimal tampering advantage, and integrity checks to confirm that forgeries are rejected.

### src/tests
This folder contains a file that has functions to test the primitives we have chosen to use above. These simply are unit tests for HMAC and AES to ensure they work as intended.