# CryptoVault — Secure Multi-Party Communication Platform

> A complete from-scratch cryptographic security system implementing RC5, XTEA,
> ElGamal, and Kyber-512 (post-quantum). Built as a university coursework project
> in applied cryptography.

---

## Quick Start (3 terminals)

```bash
# Terminal 1 — Start the bank server + CA + monitor dashboard
python demo/run_server.py

# Terminal 2 — Connect a client and start chatting
python demo/run_client.py

# Terminal 3 — Open the live monitor in browser
python demo/run_monitor.py
# Then open: http://localhost:5000
```

---

## Installation

```bash
pip install -r requirements.txt
```

**requirements.txt:**
```
flask>=3.0.0
flask-socketio>=5.3.0
rich>=13.0.0
pytest>=7.4.0
eventlet>=0.35.0
```

> ⚠️ **No cryptographic libraries.** RC5, XTEA, ElGamal, and Kyber are implemented
> from scratch using only Python math primitives.

---

## Project Structure

```
cryptovault/
├── algorithms/       RC5, XTEA, ElGamal, Kyber — from scratch
├── core/             KeyManager, CertificateAuthority, Session, Performance
├── network/          TCP Server, Client, Protocol framing
├── storage/          FileVault — file encryption at rest
├── monitor/          Flask + SocketIO live dashboard
├── tests/            6 test files, 50+ test cases
├── demo/             One-command launchers
└── handwritten_verification/   Manual calculation examples
```

---

## Architecture

```
┌──────────────────────────────────────────────────────┐
│                 CryptoVault Bank System              │
├──────────────┬───────────────────┬───────────────────┤
│  Certificate │   Bank Server     │  Client(s)        │
│  Authority   │   TCP :9443       │                   │
│              │                   │                   │
│  ElGamal     │  ┌─────────────┐  │  1. HELLO         │
│  root key    │  │  Handshake  │  │  2. Verify cert   │
│  Signs certs │  │  Protocol   │◄─┤  3. Kyber KEM     │
│              │  └──────┬──────┘  │  4. Derive key    │
│              │         │         │  5. RC5/XTEA msgs │
│              │  Session key:     │                   │
│              │  16-byte derived  │  Auto key rotate  │
│              │  from Kyber SS    │  every 100 msgs   │
└──────────────┴───────────────────┴───────────────────┘
                         │
              ┌──────────▼──────────┐
              │  Monitor Dashboard  │
              │  http://localhost:5000│
              │  7 live panels       │
              └─────────────────────┘
```

---

## Algorithms

### RC5-32/12/16 (Symmetric — data in transit + at rest)
- Word size w=32 bits, r=12 rounds, b=16-byte key
- Key schedule: 26-word S-table using constants P32=0xB7E15163, Q32=0x9E3779B9
- Encryption: A = ROTL(A⊕B, B) + S[2i], B = ROTL(B⊕A, A) + S[2i+1]
- Mode: CBC with PKCS#7 padding

### XTEA (Symmetric — alternative cipher)
- 128-bit key (4×32-bit words), 64-bit block, 32 cycles, DELTA=0x9E3779B9
- v0 += (((v1<<4)^(v1>>5))+v1) ^ (sum+key[sum&3])
- Mode: CBC with PKCS#7 padding

### ElGamal (Asymmetric — certificates + signatures)
- 512-bit safe primes, Miller-Rabin primality test (k=20 witnesses)
- Encryption: c1=g^k mod p, c2=m·y^k mod p
- Decryption: m = c2 · (c1^x)^(-1) mod p
- Signatures: (r,s) where r=g^k mod p, s=k^-1·(H-xr) mod (p-1)

### Kyber-512 Simplified (Post-Quantum — session key exchange)
- Module-LWE hardness, n=256, q=3329, k=2
- Polynomial ring: Z_{3329}[x]/(x^{256}+1)
- Key exchange via KEM: encapsulate → shared secret → session key

---

## Security Properties

| Property | Mechanism |
|---|---|
| Authentication | ElGamal-signed X.509-style certificates from CA |
| Key exchange | Kyber-512 KEM (post-quantum secure) |
| Confidentiality | RC5-CBC or XTEA-CBC |
| Forward secrecy | Session keys rotate every 100 messages |
| Data at rest | RC5-CBC with per-file IV, custom .cvault format |
| Integrity | Session key derivation via custom KDF from Kyber shared secret |

---

## Running Tests

```bash
# All tests
python -m pytest tests/ -v

# Fast tests only (skip network integration)
python -m pytest tests/ -v --ignore=tests/test_full_session.py

# Performance benchmarks
python -m core.performance
```

---

## Handwritten Verification

See `handwritten_verification/EXAMPLES.md` for:
- RC5 tiny (w=16, r=2) — full S-table, key mix, 2 round encryption
- XTEA — 2 iterations with real hex arithmetic
- ElGamal — p=23, g=5: keygen → encrypt m=10 → decrypt → verify = 10 ✓

These match the unit tests in `tests/test_elgamal.py::test_small_example_*`.

---

## Performance Results

Run `python -m core.performance` to generate your results table.

| Algorithm | Operation | Time | Ciphertext size |
|---|---|---|---|
| RC5-CBC | Encrypt 1KB | ~Xms | 1KB + 8B IV |
| XTEA-CBC | Encrypt 1KB | ~Xms | 1KB + 8B IV |
| ElGamal | Key gen (512-bit) | ~Xs | — |
| Kyber-512 | Keygen | ~Xms | — |
| Kyber-512 | Encapsulate | ~Xms | 768 bytes |

---

## Academic Integrity & AI Usage Declaration

This project was built for university coursework in Applied Cryptography.

**AI tool usage:**
- GitHub Copilot / Claude: used for code scaffolding suggestions and debugging
- All algorithmic logic verified manually against published specifications
- No AI-generated report text submitted
- All handwritten calculations performed manually by the student

**References:**
1. Rivest, R. (1994). The RC5 Encryption Algorithm. FSE 1994.
2. Wheeler, D. & Needham, R. (1997). TEA extensions. Cambridge TR.
3. ElGamal, T. (1985). A public key cryptosystem. IEEE Trans. Inf. Theory.
4. Bos et al. (2018). CRYSTALS-Kyber. IEEE EuroS&P.
5. Stallings, W. (2022). Cryptography and Network Security. Pearson.
6. Menezes, van Oorschot, Vanstone. Handbook of Applied Cryptography. CRC Press.
7. NIST SP 800-185 — SHA-3 Derived Functions.
8. RFC 2313 — PKCS#7: Cryptographic Message Syntax.
9. Ferguson, N. & Schneier, B. (2003). Practical Cryptography. Wiley.
10. Paar, C. & Pelzl, J. (2010). Understanding Cryptography. Springer.
