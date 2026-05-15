"""
algorithms/elgamal.py — ElGamal public-key encryption + digital signatures (from scratch)
No cryptographic libraries. Only os, struct, time, math, built-in pow().
"""
import os, time, math
from typing import Tuple
from monitor.event_bus import get_event_bus

__all__ = [
    'ElGamalKeyPair', 'ElGamalCipher',
    'generate_elgamal_keys',
    'elgamal_encrypt', 'elgamal_decrypt',
    'elgamal_sign', 'elgamal_verify',
    'is_prime_miller_rabin', 'modular_inverse',
    'generate_safe_prime', 'custom_hash',
]


# ===========================================================================
# PART 1 — MATHEMATICAL PRIMITIVES
# ===========================================================================

def _random_int(low: int, high: int) -> int:
    """
    Return a cryptographically random integer in [low, high] using os.urandom.
    No random/secrets library used — only os.urandom for entropy.
    """
    span    = high - low
    nbytes  = (span.bit_length() + 7) // 8
    while True:
        candidate = int.from_bytes(os.urandom(nbytes), 'big') % (span + 1)
        return low + candidate


def _random_odd(bits: int) -> int:
    """Return a random odd number of exactly `bits` bit length."""
    nbytes = (bits + 7) // 8
    n = int.from_bytes(os.urandom(nbytes), 'big')
    n |= (1 << (bits - 1))   # set high bit → ensures correct bit length
    n |= 1                    # ensure odd
    return n


# ---------------------------------------------------------------------------
# 1A. Miller-Rabin primality test
# ---------------------------------------------------------------------------
def is_prime_miller_rabin(n: int, k: int = 20) -> bool:
    """
    Probabilistic primality test using k Miller-Rabin witnesses.

    Write n-1 = 2^r * d (d odd).
    For each witness a, test: a^d ≡ 1 (mod n)  or  a^(2^j * d) ≡ -1 (mod n)
    for some j in 0..r-1.  If neither holds → n is composite.

    Returns True if n is probably prime (error prob ≤ 4^-k).
    """
    if n < 2:   return False
    if n == 2:  return True
    if n == 3:  return True
    if n % 2 == 0: return False

    # Write n-1 = 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(k):
        a = _random_int(2, n - 2)
        x = pow(a, d, n)          # built-in pow(base, exp, mod) — allowed
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False          # composite witness found
    return True


# ---------------------------------------------------------------------------
# 1B. Safe prime generation  p = 2q + 1  (Sophie Germain / safe prime pair)
# ---------------------------------------------------------------------------
def generate_safe_prime(bits: int = 512) -> Tuple[int, int]:
    """
    Generate a safe prime p = 2q + 1 where both p and q are prime.
    q is a Sophie Germain prime; p is the corresponding safe prime.

    Returns (p, q).
    Average attempts: a few hundred for 512-bit primes.
    """
    while True:
        q = _random_odd(bits - 1)
        q |= (1 << (bits - 2))          # set second-highest bit → bit length fixed
        if not is_prime_miller_rabin(q, k=20):
            continue
        p = 2 * q + 1
        if is_prime_miller_rabin(p, k=20):
            return p, q


# ---------------------------------------------------------------------------
# 1C. Find generator of the cyclic group Z*_p
# ---------------------------------------------------------------------------
def find_generator(p: int, q: int) -> int:
    """
    Find a generator g of Z*_p for safe prime p = 2q + 1.

    For safe primes the only proper subgroup orders are 1, 2, q, 2q.
    g is a generator iff:
        g^2 mod p ≠ 1   (not order 1 or 2)
        g^q mod p ≠ 1   (not order q or 1)
    """
    while True:
        g = _random_int(2, p - 1)
        if pow(g, 2, p) != 1 and pow(g, q, p) != 1:
            return g


# ---------------------------------------------------------------------------
# 1D. Extended Euclidean Algorithm and modular inverse
# ---------------------------------------------------------------------------
def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """
    Extended Euclidean Algorithm.
    Returns (gcd, x, y) such that  a*x + b*y = gcd(a, b).
    """
    if a == 0:
        return b, 0, 1
    gcd, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return gcd, x, y


def modular_inverse(a: int, m: int) -> int:
    """
    Compute a^(-1) mod m using the Extended Euclidean Algorithm.
    Raises ValueError if the inverse does not exist (gcd ≠ 1).
    """
    gcd, x, _ = extended_gcd(a % m, m)
    if gcd != 1:
        raise ValueError(f"Modular inverse does not exist: gcd({a}, {m}) = {gcd}")
    return x % m


# ---------------------------------------------------------------------------
# 1E. Custom hash function  (NO hashlib — pure arithmetic)
# ---------------------------------------------------------------------------
def custom_hash(data: bytes, output_bits: int = 256) -> int:
    """
    Custom deterministic hash function — polynomial rolling hash with mixing.

    Algorithm:
      1. Initialise state h with a known constant.
      2. For each byte b:  h = (h * PRIME_MUL + b + (h >> 13)) % MODULUS
      3. Three mixing passes:
            h = (h ^ (h >> 17)) % MODULUS
            h = (h  * PRIME_MIX) % MODULUS
            h = (h ^ (h >> 31)) % MODULUS
      4. Return h % MODULUS

    Constants chosen as large primes for good avalanche behaviour.
    """
    PRIME_MUL = 0x517CC1B727220A95
    PRIME_MIX = 0xBF58476D1CE4E5B9
    MOD       = 1 << output_bits

    h = 0x6A09E667BB67AE85        # initialisation constant
    for byte in data:
        h = (h * PRIME_MUL + byte + (h >> 13)) % MOD

    for _ in range(3):            # mixing passes
        h = (h ^ (h >> 17)) % MOD
        h = (h *  PRIME_MIX) % MOD
        h = (h ^ (h >> 31)) % MOD

    return h % MOD


# ===========================================================================
# PART 2 — ElGamal KEY GENERATION
# ===========================================================================

class ElGamalKeyPair:
    """Holds a complete ElGamal key pair with metadata."""

    def __init__(self, bits: int = 512):
        self.bits          = bits
        self.public_key    = None     # (p, g, y)
        self.private_key   = None     # (p, g, x)
        self.generated_at  = None

    def generate(self) -> 'ElGamalKeyPair':
        """Generate keys and emit KEY_GEN event."""
        t0 = time.time()
        p, q = generate_safe_prime(self.bits)
        g    = find_generator(p, q)
        x    = _random_int(2, p - 2)     # private key
        y    = pow(g, x, p)              # public key component: y = g^x mod p

        self.public_key   = (p, g, y)
        self.private_key  = (p, g, x)
        self.generated_at = time.time()
        elapsed = self.generated_at - t0

        try:
            get_event_bus().emit({
                'type': 'KEY_GEN', 'algorithm': 'ElGamal',
                'timestamp': self.generated_at,
                'data': {
                    'bits': self.bits,
                    'p_preview': hex(p)[:18] + '...',
                    'g': g,
                    'y_preview': hex(y)[:18] + '...',
                    'generation_time_ms': elapsed * 1000,
                }
            })
        except Exception:
            pass
        return self

    def get_public_dict(self) -> dict:
        """JSON-serializable public key."""
        p, g, y = self.public_key
        return {'p': p, 'g': g, 'y': y}

    def get_private_dict(self) -> dict:
        """JSON-serializable private key."""
        p, g, x = self.private_key
        return {'p': p, 'g': g, 'x': x}


def generate_elgamal_keys(bits: int = 512) -> Tuple[tuple, tuple]:
    """Generate and return (public_key, private_key) tuples."""
    kp = ElGamalKeyPair(bits).generate()
    return kp.public_key, kp.private_key


# ===========================================================================
# PART 3 — ENCRYPTION / DECRYPTION
# ===========================================================================

def elgamal_encrypt(m_int: int, public_key: tuple) -> Tuple[int, int]:
    """
    ElGamal encryption.

    c1 = g^k mod p           (ephemeral public value)
    c2 = m * y^k mod p       (masked message)

    Args:
        m_int      : message as integer, must satisfy 0 < m_int < p
        public_key : (p, g, y)

    Returns:
        (c1, c2)
    """
    p, g, y = public_key
    if not (0 < m_int < p):
        raise ValueError(f"Message {m_int} out of range (0, {p})")

    t0 = time.time()
    k  = _random_int(2, p - 2)       # ephemeral secret
    c1 = pow(g, k, p)                # c1 = g^k mod p
    c2 = (m_int * pow(y, k, p)) % p  # c2 = m * y^k mod p

    try:
        get_event_bus().emit({
            'type': 'ENCRYPT', 'algorithm': 'ElGamal',
            'timestamp': time.time(),
            'data': {
                'c1_hex': hex(c1)[:18] + '...',
                'c2_hex': hex(c2)[:18] + '...',
                'time_ms': (time.time() - t0) * 1000,
            }
        })
    except Exception:
        pass
    return (c1, c2)


def elgamal_decrypt(c1: int, c2: int, private_key: tuple) -> int:
    """
    ElGamal decryption.

    s     = c1^x mod p        (recover shared secret)
    s_inv = s^(-1) mod p      (via Extended Euclidean)
    m     = c2 * s_inv mod p  (unmask message)

    Args:
        c1, c2      : ciphertext pair
        private_key : (p, g, x)

    Returns:
        plaintext integer m
    """
    p, g, x = private_key
    t0 = time.time()
    s     = pow(c1, x, p)
    s_inv = modular_inverse(s, p)
    m     = (c2 * s_inv) % p

    try:
        get_event_bus().emit({
            'type': 'DECRYPT', 'algorithm': 'ElGamal',
            'timestamp': time.time(),
            'data': {
                'shared_secret_preview': hex(s)[:10] + '...',
                'time_ms': (time.time() - t0) * 1000,
            }
        })
    except Exception:
        pass
    return m


# ---------------------------------------------------------------------------
# Bytes ↔ integer helpers
# ---------------------------------------------------------------------------
def bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, 'big')


def int_to_bytes(n: int, length: int) -> bytes:
    return n.to_bytes(length, 'big')


def encrypt_bytes(data: bytes, public_key: tuple) -> Tuple[int, int]:
    """Encrypt raw bytes as an ElGamal ciphertext pair."""
    m_int = bytes_to_int(data)
    return elgamal_encrypt(m_int, public_key)


def decrypt_bytes(c1: int, c2: int, private_key: tuple, length: int) -> bytes:
    """Decrypt an ElGamal ciphertext pair back to bytes."""
    m_int = elgamal_decrypt(c1, c2, private_key)
    return int_to_bytes(m_int, length)


# ===========================================================================
# PART 4 — DIGITAL SIGNATURES
# ===========================================================================

def elgamal_sign(message_bytes: bytes, private_key: tuple) -> Tuple[int, int]:
    """
    ElGamal digital signature.

    H  = custom_hash(message) mod (p-1)
    r  = g^k mod p               (k chosen coprime to p-1)
    s  = k^(-1) * (H - x*r) mod (p-1)

    Args:
        message_bytes : raw message bytes
        private_key   : (p, g, x)

    Returns:
        (r, s) signature pair
    """
    p, g, x = private_key
    p1 = p - 1
    t0 = time.time()

    H = custom_hash(message_bytes, output_bits=256) % p1

    # Find k coprime to p-1
    while True:
        k = _random_int(2, p - 2)
        if math.gcd(k, p1) == 1:
            break

    r     = pow(g, k, p)
    k_inv = modular_inverse(k, p1)
    s     = (k_inv * (H - x * r)) % p1

    try:
        get_event_bus().emit({
            'type': 'SIGN', 'algorithm': 'ElGamal',
            'timestamp': time.time(),
            'data': {
                'r_preview': hex(r)[:18] + '...',
                's_preview': hex(s)[:18] + '...',
                'hash_preview': hex(H)[:18] + '...',
                'time_ms': (time.time() - t0) * 1000,
            }
        })
    except Exception:
        pass
    return (r, s)


def elgamal_verify(message_bytes: bytes, signature: Tuple[int, int],
                   public_key: tuple) -> bool:
    """
    ElGamal signature verification.

    Valid iff:  g^H ≡ y^r * r^s  (mod p)
    where H = custom_hash(message) mod (p-1)

    Args:
        message_bytes : raw message bytes
        signature     : (r, s) pair
        public_key    : (p, g, y)

    Returns:
        True if signature is valid, False otherwise.
    """
    r, s = signature
    p, g, y = public_key
    t0 = time.time()

    if not (0 < r < p):
        return False
    if not (0 < s < p - 1):
        return False

    H   = custom_hash(message_bytes, output_bits=256) % (p - 1)
    lhs = pow(g, H, p)
    rhs = (pow(y, r, p) * pow(r, s, p)) % p
    result = (lhs == rhs)

    try:
        get_event_bus().emit({
            'type': 'VERIFY', 'algorithm': 'ElGamal',
            'timestamp': time.time(),
            'data': {
                'result': result,
                'hash_preview': hex(H)[:18] + '...',
                'time_ms': (time.time() - t0) * 1000,
            }
        })
    except Exception:
        pass
    return result


# ===========================================================================
# ElGamalCipher convenience class
# ===========================================================================

class ElGamalCipher:
    """ElGamal encryption and digital signatures — class wrapper."""

    def __init__(self, public_key: tuple = None, private_key: tuple = None):
        self.public_key  = public_key
        self.private_key = private_key

    def encrypt(self, plaintext_int: int) -> Tuple[int, int]:
        return elgamal_encrypt(plaintext_int, self.public_key)

    def decrypt(self, c1: int, c2: int) -> int:
        return elgamal_decrypt(c1, c2, self.private_key)

    def encrypt_bytes(self, data: bytes) -> Tuple[int, int]:
        return encrypt_bytes(data, self.public_key)

    def decrypt_bytes(self, c1: int, c2: int, length: int) -> bytes:
        return decrypt_bytes(c1, c2, self.private_key, length)

    def sign(self, message: bytes) -> Tuple[int, int]:
        return elgamal_sign(message, self.private_key)

    def verify(self, message: bytes, signature: Tuple[int, int]) -> bool:
        return elgamal_verify(message, signature, self.public_key)


# =============================================================================
# HANDWRITTEN VERIFICATION EXAMPLE — ElGamal (p=23, g=5)
# =============================================================================
#
# Parameters: p=23 (prime), g=5 (generator)
#
# ── STEP 1: Key Generation ────────────────────────────────────────────────
#
#   Private key: x = 6
#   Public key:  y = g^x mod p = 5^6 mod 23
#
#   Compute 5^6 mod 23 step by step:
#     5^1 mod 23 =   5
#     5^2 mod 23 =  25 mod 23 =  2
#     5^3 mod 23 =  10         (5 * 2  = 10)
#     5^4 mod 23 =  50 mod 23 =  4  (50 = 2*23 + 4)
#     5^5 mod 23 =  20         (5 * 4  = 20)
#     5^6 mod 23 = 100 mod 23 =  8  (100 = 4*23 + 8)
#
#   → y = 8
#   Public key:  (p=23, g=5, y=8)
#   Private key: (p=23, g=5, x=6)
#
# ── STEP 2: Encrypt message m=10 with ephemeral k=3 ──────────────────────
#
#   c1 = g^k mod p = 5^3 mod 23
#      = 125 mod 23
#      = 125 - 5*23 = 125 - 115 = 10
#   → c1 = 10
#
#   y^k mod p = 8^3 mod 23 = 512 mod 23
#     512 / 23 = 22 remainder 6  (22*23 = 506, 512-506 = 6)
#   → y^k = 6
#
#   c2 = m * y^k mod p = 10 * 6 mod 23
#      = 60 mod 23
#      = 60 - 2*23 = 60 - 46 = 14
#   → c2 = 14
#
#   Ciphertext: (c1=10, c2=14)
#
# ── STEP 3: Decrypt ciphertext (c1=10, c2=14) ────────────────────────────
#
#   Recover shared secret:
#     s = c1^x mod p = 10^6 mod 23
#       10^1 mod 23 = 10
#       10^2 mod 23 = 100 mod 23 = 8
#       10^3 mod 23 = 80 mod 23  = 80 - 3*23 = 80 - 69 = 11
#       10^6 mod 23 = (10^3)^2 mod 23 = 11^2 mod 23
#                   = 121 mod 23 = 121 - 5*23 = 121 - 115 = 6
#     → s = 6
#
#   Compute s^(-1) mod 23 via Extended Euclidean Algorithm:
#     Find x such that  6x ≡ 1 (mod 23)
#
#     Extended GCD(6, 23):
#       23 = 3*6 + 5   →  5 = 23 - 3*6
#        6 = 1*5 + 1   →  1 = 6 - 1*5
#        5 = 5*1 + 0
#
#     Back-substitute:
#       1 = 6 - 1*5
#         = 6 - 1*(23 - 3*6)
#         = 6 - 23 + 3*6
#         = 4*6 - 1*23
#
#     So x = 4  →  6^(-1) mod 23 = 4  ✓
#
#   Recover message:
#     m = c2 * s_inv mod p
#       = 14 * 4 mod 23
#       = 56 mod 23
#       = 56 - 2*23 = 56 - 46 = 10  ✓
#
#   Decrypted message = 10  ✓  (matches original plaintext)
#
# ── STEP 4: Digital Signature (p=23, g=5, x=6, sign "hello") ─────────────
#
#   H = custom_hash(b"hello") mod (p-1)
#     = custom_hash(b"hello") mod 22
#     (specific value depends on hash — treat as H for illustration)
#
#   Choose k=5  (gcd(5, 22) = 1  ✓)
#   r = g^k mod p = 5^5 mod 23 = 3125 mod 23
#     3125 / 23 = 135 remainder 20  (135*23=3105, 3125-3105=20)
#   → r = 20
#
#   k^(-1) mod (p-1) = 5^(-1) mod 22:
#     GCD(5, 22): 22=4*5+2, 5=2*2+1 → 1=5-2*2=5-2*(22-4*5)=9*5-2*22
#     → 5^(-1) mod 22 = 9
#
#   s = k^(-1) * (H - x*r) mod (p-1)
#     = 9 * (H - 6*20) mod 22
#     = 9 * (H - 120) mod 22
#     = 9 * (H - 10) mod 22   (since 120 mod 22 = 10)
#
#   Verification: g^H ≡ y^r * r^s (mod p)
#
# =============================================================================
