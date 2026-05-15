"""
algorithms/kyber.py
Kyber-512 simplified post-quantum KEM (educational, from scratch).

No cryptographic libraries. Only os, struct, time.
"""
import os
import struct
import time
from typing import List, Tuple

from monitor.event_bus import get_event_bus

__all__ = [
    'KyberKEM',
    'kyber_keygen', 'kyber_encapsulate', 'kyber_decapsulate',
    'kyber_encap', 'kyber_decap',
    'poly_new', 'poly_reduce', 'poly_add', 'poly_sub', 'poly_mul',
    'cbd', 'xof_bytes', 'expand_matrix_a', 'sample_uniform_poly',
    'encode_poly_compressed', 'decode_poly_compressed',
    'pack_bits', 'unpack_bits',
    'encode_message', 'decode_message',
]

# ---------------------------------------------------------------------------
# Kyber-512 parameters
# ---------------------------------------------------------------------------
KYBER_N = 256
KYBER_Q = 3329
KYBER_K = 2
KYBER_ETA1 = 3
KYBER_ETA2 = 2
KYBER_DU = 10
KYBER_DV = 4

KYBER_SYMBYTES = 32
KYBER_N_BYTES = KYBER_N // 8


# ---------------------------------------------------------------------------
# Polynomial arithmetic in R_q = Z_q[x]/(x^n + 1)
# ---------------------------------------------------------------------------

def poly_new() -> List[int]:
    """Create zero polynomial with 256 coefficients."""
    return [0] * KYBER_N


def poly_reduce(poly: List[int], q: int = KYBER_Q) -> List[int]:
    """Reduce all coefficients mod q. Result in [0, q)."""
    return [c % q for c in poly]


def poly_add(a: List[int], b: List[int], q: int = KYBER_Q) -> List[int]:
    """Coefficient-wise addition mod q."""
    return [(a[i] + b[i]) % q for i in range(KYBER_N)]


def poly_sub(a: List[int], b: List[int], q: int = KYBER_Q) -> List[int]:
    """Coefficient-wise subtraction mod q."""
    return [(a[i] - b[i]) % q for i in range(KYBER_N)]


def poly_mul(a: List[int], b: List[int], n: int = KYBER_N, q: int = KYBER_Q) -> List[int]:
    """
    Schoolbook polynomial multiplication in Z_q[x]/(x^n + 1).
    When x^n appears, replace with -1 (i.e. x^n ≡ -1 mod x^n+1).
    """
    result = [0] * n
    for i in range(n):
        for j in range(n):
            index = i + j
            if index < n:
                result[index] = (result[index] + a[i] * b[j]) % q
            else:
                result[index - n] = (result[index - n] - a[i] * b[j]) % q
    return result


# ---------------------------------------------------------------------------
# Custom XOF (eXtendable Output Function)
# ---------------------------------------------------------------------------

def xof_bytes(seed: bytes, length: int) -> bytes:
    """
    Custom deterministic XOF using arithmetic-only mixing.
    Produces 'length' bytes from a seed.
    """
    state = int.from_bytes(seed, 'little')
    output = bytearray()
    counter = 0
    while len(output) < length:
        state = (state * 6364136223846793005 + counter + 1442695040888963407) % (1 << 64)
        mixed = state ^ (state >> 33)
        mixed = (mixed * 0xFF51AFD7ED558CCD) % (1 << 64)
        mixed = mixed ^ (mixed >> 33)
        output.extend(mixed.to_bytes(8, 'little'))
        counter += 1
    return bytes(output[:length])


def sample_uniform_poly(byte_stream: bytes) -> List[int]:
    """
    Rejection sampling: extract 12-bit values from bytes, keep those < q.
    Each pair of 3 bytes gives two 12-bit values.
    """
    coeffs = []
    i = 0
    while len(coeffs) < KYBER_N and i + 2 < len(byte_stream):
        b0, b1, b2 = byte_stream[i], byte_stream[i + 1], byte_stream[i + 2]
        val1 = b0 | ((b1 & 0x0F) << 8)
        val2 = (b1 >> 4) | (b2 << 4)
        if val1 < KYBER_Q:
            coeffs.append(val1)
        if val2 < KYBER_Q and len(coeffs) < KYBER_N:
            coeffs.append(val2)
        i += 3
    if len(coeffs) < KYBER_N:
        coeffs.extend([0] * (KYBER_N - len(coeffs)))
    return coeffs[:KYBER_N]


def expand_matrix_a(rho: bytes, k: int) -> List[List[List[int]]]:
    """Generate the public matrix A (k x k) from seed rho."""
    A = [[poly_new() for _ in range(k)] for _ in range(k)]
    for i in range(k):
        for j in range(k):
            seed = rho + bytes([j, i])
            xof_output = xof_bytes(seed, KYBER_N * 3)
            A[i][j] = sample_uniform_poly(xof_output)
    return A


# ---------------------------------------------------------------------------
# Noise distribution (Centered Binomial Distribution)
# ---------------------------------------------------------------------------

def cbd(eta: int, seed_bytes: bytes, offset: int = 0) -> List[int]:
    """
    Sample a polynomial from CBD(eta).
    Each coefficient is popcount(a) - popcount(b) for eta bits each.
    """
    needed_bits = 2 * eta * KYBER_N
    needed_bytes = (needed_bits + 7) // 8
    seed = seed_bytes + struct.pack('<I', offset)
    prf = xof_bytes(seed, needed_bytes)

    bit_stream = int.from_bytes(prf, 'little')
    mask = (1 << eta) - 1
    coeffs = []
    for i in range(KYBER_N):
        bits = (bit_stream >> (i * 2 * eta)) & ((1 << (2 * eta)) - 1)
        a = bits & mask
        b = (bits >> eta) & mask
        coeff = a.bit_count() - b.bit_count()
        coeffs.append(coeff % KYBER_Q)
    return coeffs


def _sample_cbd(eta: int, seed: bytes, nonce: int) -> List[int]:
    return cbd(eta, seed, offset=nonce)


# ---------------------------------------------------------------------------
# Compression / decompression
# ---------------------------------------------------------------------------

def pack_bits(values: List[int], bits_per_val: int) -> bytes:
    """Pack a list of integers (each 'bits_per_val' bits wide) into bytes."""
    bit_stream = 0
    bit_count = 0
    result = []
    mask = (1 << bits_per_val) - 1
    for v in values:
        bit_stream |= (v & mask) << bit_count
        bit_count += bits_per_val
        while bit_count >= 8:
            result.append(bit_stream & 0xFF)
            bit_stream >>= 8
            bit_count -= 8
    if bit_count > 0:
        result.append(bit_stream & 0xFF)
    return bytes(result)


def unpack_bits(data: bytes, bits_per_val: int, count: int) -> List[int]:
    """Reverse of pack_bits."""
    bit_stream = int.from_bytes(data, 'little')
    mask = (1 << bits_per_val) - 1
    return [(bit_stream >> (i * bits_per_val)) & mask for i in range(count)]


def encode_poly_compressed(poly: List[int], d: int) -> bytes:
    """Compress polynomial to d bits and pack into bytes."""
    compressed = [round(c * (2 ** d) / KYBER_Q) % (2 ** d) for c in poly]
    return pack_bits(compressed, d)


def decode_poly_compressed(data: bytes, d: int) -> List[int]:
    """Unpack d-bit values then dequantize to Z_q."""
    compressed = unpack_bits(data, d, KYBER_N)
    return [round(c * KYBER_Q / (2 ** d)) % KYBER_Q for c in compressed]


def encode_message(msg_bytes: bytes) -> List[int]:
    """Encode 32-byte message as polynomial (1 bit per coefficient)."""
    if len(msg_bytes) != KYBER_SYMBYTES:
        raise ValueError('Message must be 32 bytes for Kyber-512 encoding')
    poly = poly_new()
    for byte_idx, byte in enumerate(msg_bytes):
        for bit_idx in range(8):
            coeff_idx = byte_idx * 8 + bit_idx
            if coeff_idx < KYBER_N:
                bit = (byte >> bit_idx) & 1
                poly[coeff_idx] = 1665 if bit else 0
    return poly


def decode_message(poly: List[int]) -> bytes:
    """Recover 32-byte message from polynomial coefficients."""
    bits = []
    for c in poly[:KYBER_N]:
        c_reduced = c % KYBER_Q
        bit = 1 if (832 < c_reduced < 2497) else 0
        bits.append(bit)
    result = bytearray(32)
    for i, bit in enumerate(bits):
        result[i // 8] |= (bit << (i % 8))
    return bytes(result)


# ---------------------------------------------------------------------------
# Simple KDF / hash
# ---------------------------------------------------------------------------

def custom_hash(data: bytes, output_bits: int = 256) -> int:
    """Deterministic arithmetic-only hash, returns an integer."""
    PRIME_MUL = 0x517CC1B727220A95
    PRIME_MIX = 0xBF58476D1CE4E5B9
    MOD = 1 << output_bits

    h = 0x6A09E667BB67AE85
    for byte in data:
        h = (h * PRIME_MUL + byte + (h >> 13)) % MOD
    for _ in range(3):
        h = (h ^ (h >> 17)) % MOD
        h = (h * PRIME_MIX) % MOD
        h = (h ^ (h >> 31)) % MOD
    return h % MOD


def simple_kdf(msg: bytes) -> bytes:
    return custom_hash(msg, output_bits=256).to_bytes(32, 'big')


# ---------------------------------------------------------------------------
# Kyber KEM — keygen / encapsulate / decapsulate
# ---------------------------------------------------------------------------

def kyber_keygen() -> Tuple[tuple, tuple]:
    """
    Kyber-512 key generation.
    Returns: (public_key, private_key)
    public_key  = (rho, b_vector)
    private_key = (s_vector,)
    """
    t0 = time.time()
    d = os.urandom(KYBER_SYMBYTES * 2)
    rho, sigma = d[:KYBER_SYMBYTES], d[KYBER_SYMBYTES:]

    A = expand_matrix_a(rho, k=KYBER_K)

    s = [_sample_cbd(KYBER_ETA1, sigma, nonce=i) for i in range(KYBER_K)]
    e = [_sample_cbd(KYBER_ETA1, sigma, nonce=KYBER_K + i) for i in range(KYBER_K)]

    b = []
    for i in range(KYBER_K):
        acc = poly_new()
        for j in range(KYBER_K):
            acc = poly_add(acc, poly_mul(A[i][j], s[j]))
        acc = poly_add(acc, e[i])
        b.append(poly_reduce(acc))

    public_key = (rho, [poly_reduce(p) for p in b])
    private_key = ([poly_reduce(p) for p in s],)

    try:
        get_event_bus().emit({
            'type': 'KEY_GEN',
            'algorithm': 'Kyber-512',
            'timestamp': time.time(),
            'data': {
                'n': KYBER_N,
                'q': KYBER_Q,
                'k': KYBER_K,
                'rho_hex': rho.hex(),
                'b_poly_preview': b[0][:8],
                'time_ms': (time.time() - t0) * 1000,
            },
        })
    except Exception:
        pass

    return public_key, private_key


def kyber_encapsulate(public_key: tuple) -> Tuple[bytes, bytes]:
    """
    Encapsulate: generate a random message and encrypt it under the public key.
    Returns (ciphertext_bytes, shared_secret_bytes).
    """
    t0 = time.time()
    m = os.urandom(KYBER_SYMBYTES)
    rho, b = public_key

    A = expand_matrix_a(rho, k=KYBER_K)

    coins = os.urandom(KYBER_SYMBYTES)
    r = [_sample_cbd(KYBER_ETA2, coins, nonce=i) for i in range(KYBER_K)]
    e1 = [_sample_cbd(KYBER_ETA2, coins, nonce=KYBER_K + i) for i in range(KYBER_K)]
    e2 = _sample_cbd(KYBER_ETA2, coins, nonce=2 * KYBER_K)

    u = []
    for i in range(KYBER_K):
        acc = poly_new()
        for j in range(KYBER_K):
            acc = poly_add(acc, poly_mul(A[j][i], r[j]))
        acc = poly_add(acc, e1[i])
        u.append(poly_reduce(acc))

    v = poly_new()
    for i in range(KYBER_K):
        v = poly_add(v, poly_mul(b[i], r[i]))
    v = poly_add(v, e2)
    v = poly_add(v, encode_message(m))
    v = poly_reduce(v)

    u0 = encode_poly_compressed(u[0], KYBER_DU)
    u1 = encode_poly_compressed(u[1], KYBER_DU)
    v_comp = encode_poly_compressed(v, KYBER_DV)
    ciphertext = u0 + u1 + v_comp

    shared_secret = simple_kdf(m)

    try:
        get_event_bus().emit({
            'type': 'ENCAPSULATE',
            'algorithm': 'Kyber-512',
            'timestamp': time.time(),
            'data': {
                'ciphertext_len': len(ciphertext),
                'shared_secret_hex': shared_secret.hex(),
                'u_preview': u[0][:8],
                'v_preview': v[:8],
                'time_ms': (time.time() - t0) * 1000,
            },
        })
    except Exception:
        pass

    return ciphertext, shared_secret


def kyber_decapsulate(ciphertext: bytes, private_key: tuple) -> bytes:
    """
    Decapsulate: recover shared secret from ciphertext using private key.
    """
    t0 = time.time()
    (s,) = private_key

    u_len = KYBER_N * KYBER_DU // 8
    v_len = KYBER_N * KYBER_DV // 8

    u0 = decode_poly_compressed(ciphertext[:u_len], KYBER_DU)
    u1 = decode_poly_compressed(ciphertext[u_len:u_len * 2], KYBER_DU)
    v = decode_poly_compressed(ciphertext[u_len * 2:u_len * 2 + v_len], KYBER_DV)

    u = [u0, u1]

    dot = poly_new()
    for i in range(KYBER_K):
        dot = poly_add(dot, poly_mul(s[i], u[i]))
    mp = poly_sub(v, dot)

    m_recovered = decode_message(mp)
    shared_secret = simple_kdf(m_recovered)

    try:
        get_event_bus().emit({
            'type': 'DECAPSULATE',
            'algorithm': 'Kyber-512',
            'timestamp': time.time(),
            'data': {
                'shared_secret_hex': shared_secret.hex(),
                'success': True,
                'time_ms': (time.time() - t0) * 1000,
            },
        })
    except Exception:
        pass

    return shared_secret


# Backwards-compatible aliases (older naming)
def kyber_encap(public_key: tuple) -> Tuple[bytes, bytes]:
    return kyber_encapsulate(public_key)


def kyber_decap(ciphertext: bytes, private_key: tuple) -> bytes:
    return kyber_decapsulate(ciphertext, private_key)


# ---------------------------------------------------------------------------
# KyberKEM class wrapper
# ---------------------------------------------------------------------------

class KyberKEM:
    """
    Kyber-512 Key Encapsulation Mechanism (simplified educational implementation).
    Based on Module Learning With Errors (MLWE).
    """
    N = KYBER_N
    Q = KYBER_Q
    K = KYBER_K
    ETA1 = KYBER_ETA1
    ETA2 = KYBER_ETA2
    DU = KYBER_DU
    DV = KYBER_DV

    def __init__(self):
        self.public_key = None
        self.private_key = None

    def keygen(self) -> tuple:
        """Generate a fresh key pair. Returns (public_key, private_key)."""
        self.public_key, self.private_key = kyber_keygen()
        return self.public_key, self.private_key

    def encapsulate(self, public_key: tuple = None) -> tuple:
        """Returns (ciphertext_bytes, shared_secret_bytes)."""
        pk = public_key or self.public_key
        if pk is None:
            raise ValueError('Public key is not set')
        return kyber_encapsulate(pk)

    def decapsulate(self, ciphertext: bytes, private_key: tuple = None) -> bytes:
        """Returns shared_secret_bytes matching encapsulate's output."""
        sk = private_key or self.private_key
        if sk is None:
            raise ValueError('Private key is not set')
        return kyber_decapsulate(ciphertext, sk)

    def get_public_key_info(self) -> dict:
        """Returns JSON-serializable summary for monitor dashboard."""
        pk_rho, pk_b = self.public_key
        return {
            'algorithm': 'Kyber-512 (simplified)',
            'n': self.N,
            'q': self.Q,
            'k': self.K,
            'rho_hex': pk_rho.hex(),
            'b_preview': [pk_b[i][:8] for i in range(self.K)],
        }
