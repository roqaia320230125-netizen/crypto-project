# CryptoVault — Handwritten Verification Examples
## Step-by-Step Manual Calculations for Submission

> Write these calculations on paper for your submission.
> Every step is shown so you can copy the work exactly.

---

## EXAMPLE 1: RC5 Tiny Version (w=16, r=2, b=4)

**Parameters:** word size w=16 bits, r=2 rounds, b=4 key bytes

**Constants:**
- P16 = 0xB7E1  (from Euler's number: floor((e-2) × 2^16))
- Q16 = 0x9E37  (from golden ratio: floor((φ-1) × 2^16))

**Key bytes:** [0x12, 0x34, 0x56, 0x78]

---

### Step 1 — Convert key to L array (2 words of 16 bits, little-endian)

```
L[0] = 0x12 | (0x34 << 8) = 0x3412
L[1] = 0x56 | (0x78 << 8) = 0x7856
```

---

### Step 2 — Initialize S table (t = 2×(r+1) = 6 words)

```
S[0] = P16               = 0xB7E1
S[1] = P16 + Q16 mod 2^16 = 0xB7E1 + 0x9E37 = 0x15618 mod 65536 = 0x5618
S[2] = S[1] + Q16         = 0x5618 + 0x9E37 = 0xF44F
S[3] = S[2] + Q16         = 0xF44F + 0x9E37 = 0x19286 mod 65536 = 0x9286
S[4] = S[3] + Q16         = 0x9286 + 0x9E37 = 0x130BD mod 65536 = 0x30BD
S[5] = S[4] + Q16         = 0x30BD + 0x9E37 = 0xCEF4
```

---

### Step 3 — Key Mixing (ROTL is left rotation on 16-bit words)

**ROTL(x, y) = ((x << (y%16)) | (x >> (16 - y%16))) & 0xFFFF**

Iterations = 3 × max(t=6, c=2) = 18. Show first 4:

**Iteration 1 (i=0, j=0, A=0, B=0):**
```
S[0] = ROTL((S[0]+A+B) mod 2^16, 3)
     = ROTL((0xB7E1+0+0), 3)
     = ROTL(0xB7E1, 3)
     = (0xB7E1 << 3) | (0xB7E1 >> 13)  [all mod 0xFFFF]
     = 0x5BF08 mod 65536 | 0x5
     Wait: 0xB7E1 = 1011 0111 1110 0001
     Shift left 3:  1011 1111 0000 1000 | lower bits from right shift
     = 0xBF08 | 0x0005 = 0xBF0D
→  A = S[0] = 0xBF0D,   i = 1

L[0] = ROTL((L[0]+A+B) mod 2^16, (A+B) mod 16)
     = ROTL((0x3412 + 0xBF0D + 0) mod 65536, 0xBF0D mod 16)
     = ROTL(0xF31F, 13)
     = (0xF31F << 13) | (0xF31F >> 3)
     = 0xE0000 mod 65536 | 0x1E63 = 0xE63  (show full bit calculation)
→  B = L[0] = 0xE63,    j = 1
```

**Iteration 2 (i=1, j=1):**
```
S[1] = ROTL((S[1]+A+B) mod 2^16, 3)
     = ROTL((0x5618 + 0xBF0D + 0xE63) mod 65536, 3)
     = ROTL(0x12398 mod 65536, 3)
     = ROTL(0x2398, 3)
     = ... [show bit shift]
→ updated S[1], A = S[1],  i = 2

L[1] = ROTL((L[1]+A+B) mod 2^16, (A+B) mod 16)
→ updated L[1], B = L[1],  j = 0
```

*(Continue on paper for all 18 iterations)*

---

### Step 4 — Encrypt plaintext block [A=0x0001, B=0x0002]

```
A = (A + S[0]) mod 2^16 = (0x0001 + <S[0] after mixing>) mod 65536
B = (B + S[1]) mod 2^16 = (0x0002 + <S[1] after mixing>) mod 65536

Round 1:
  A = ROTL((A XOR B), B mod 16) + S[2]) mod 2^16
  B = ROTL((B XOR A), A mod 16) + S[3]) mod 2^16

Round 2:
  A = ROTL((A XOR B), B mod 16) + S[4]) mod 2^16
  B = ROTL((B XOR A), A mod 16) + S[5]) mod 2^16

Ciphertext: [A, B]
```

---

## EXAMPLE 2: XTEA (2 iterations shown)

**Parameters:** DELTA = 0x9E3779B9

**Key words:** key = [0x00000001, 0x00000002, 0x00000003, 0x00000004]

**Plaintext block:** v0 = 0x00000001, v1 = 0x00000002

All arithmetic mod 2^32 = 0x100000000

---

### Iteration 1 (i=0, sum starts at 0):

**Update v0:**
```
v1 << 4 = 0x00000002 << 4 = 0x00000020
v1 >> 5 = 0x00000002 >> 5 = 0x00000000
(v1<<4) XOR (v1>>5) = 0x20 XOR 0x0 = 0x20
((v1<<4)^(v1>>5)) + v1 = 0x20 + 0x02 = 0x22
sum + key[sum & 3] = 0 + key[0] = 0x00000001
0x22 XOR 0x00000001 = 0x23
v0 = (v0 + 0x23) mod 2^32 = 0x00000001 + 0x23 = 0x00000024
```

**Update sum:**
```
sum = (0 + 0x9E3779B9) mod 2^32 = 0x9E3779B9
```

**Update v1:**
```
v0 (new) = 0x00000024
v0 << 4 = 0x00000240
v0 >> 5 = 0x00000001
(v0<<4) XOR (v0>>5) = 0x240 XOR 0x1 = 0x241
((v0<<4)^(v0>>5)) + v0 = 0x241 + 0x24 = 0x265
sum >> 11 = 0x9E3779B9 >> 11 = 0x13C6EF
(sum >> 11) & 3 = 0x13C6EF & 3 = 3
sum + key[3] = 0x9E3779B9 + 0x00000004 = 0x9E3779BD
0x265 XOR 0x9E3779BD = 0x9E377DD8
v1 = (v1 + 0x9E377DD8) mod 2^32
   = (0x00000002 + 0x9E377DD8) mod 2^32
   = 0x9E377DDA
```

**After iteration 1:** v0 = 0x00000024, v1 = 0x9E377DDA, sum = 0x9E3779B9

---

### Iteration 2 (i=1):

```
v1 << 4  = 0x9E377DDA << 4 = 0xE377DDA0  (mod 2^32)
v1 >> 5  = 0x9E377DDA >> 5 = 0x04F1BBEE
(v1<<4) XOR (v1>>5) = 0xE377DDA0 XOR 0x04F1BBEE = 0xE786664E
((v1<<4)^(v1>>5)) + v1 = 0xE786664E + 0x9E377DDA = 0x185BDE428 mod 2^32 = 0x85BDE428
sum + key[sum & 3] = 0x9E3779B9 + key[0x9E3779B9 & 3]
0x9E3779B9 & 3 = 1  → key[1] = 0x00000002
= 0x9E3779B9 + 0x2 = 0x9E3779BB
0x85BDE428 XOR 0x9E3779BB = 0x1B6A9D93
v0 = (0x00000024 + 0x1B6A9D93) mod 2^32 = 0x1B6A9DB7

sum = (0x9E3779B9 + 0x9E3779B9) mod 2^32 = 0x3C6EF372

[continue v1 update with new v0 and updated sum...]
```

---

## EXAMPLE 3: ElGamal (p=23, g=5, x=6)

**Setup:** Prime p=23, generator g=5, private key x=6

---

### Step 1 — Key Generation

```
y = g^x mod p = 5^6 mod 23

Compute step-by-step using repeated squaring:
5^1 = 5
5^2 = 5×5 = 25;   25 mod 23 = 2
5^4 = 2×2 = 4
5^6 = 5^4 × 5^2 = 4 × 2 = 8;   8 mod 23 = 8

→ Public key y = 8
→ Public key:  (p=23, g=5, y=8)
→ Private key: (p=23, g=5, x=6)
```

---

### Step 2 — Encryption (message m=10, ephemeral k=3)

```
c1 = g^k mod p = 5^3 mod 23
   = 5×5×5 = 125;  125 mod 23 = 125 - 5×23 = 125-115 = 10
   → c1 = 10

y^k mod p = 8^3 mod 23
  8^2 = 64;  64 mod 23 = 64 - 2×23 = 18
  8^3 = 8×18 = 144; 144 mod 23 = 144 - 6×23 = 144-138 = 6
  → y^k = 6

c2 = m × y^k mod p = 10 × 6 mod 23 = 60 mod 23
   60 = 2×23 + 14  → 60 mod 23 = 14
   → c2 = 14

→ Ciphertext: (c1=10, c2=14)
```

---

### Step 3 — Decryption

```
s = c1^x mod p = 10^6 mod 23

Repeated squaring:
10^1 = 10
10^2 = 100;  100 mod 23 = 100 - 4×23 = 8
10^3 = 10×8 = 80; 80 mod 23 = 80 - 3×23 = 11
10^6 = (10^3)^2 = 11^2 = 121; 121 mod 23 = 121 - 5×23 = 6
→ s = 6

Find s^(-1) mod p = 6^(-1) mod 23 using Extended Euclidean:
  23 = 3×6 + 5       → 5 = 23 - 3×6
   6 = 1×5 + 1       → 1 = 6 - 1×5
   5 = 5×1 + 0       (done)

Back-substitute:
  1 = 6 - 1×5
    = 6 - 1×(23 - 3×6)
    = 4×6 - 1×23

So: 6^(-1) mod 23 = 4

Verify: 6 × 4 = 24 = 1 mod 23 ✓

Recover message:
m = c2 × s^(-1) mod p = 14 × 4 mod 23
  = 56 mod 23
  56 = 2×23 + 10  → 56 mod 23 = 10

→ Decrypted message = 10 ✓ (matches original m=10)
```

---

*These examples match the small-value test cases in `tests/test_elgamal.py`. Run the tests to confirm your implementation produces the same numbers.*
