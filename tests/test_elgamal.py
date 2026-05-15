"""
Tests for ElGamal encryption, key generation, and signatures.
Includes the hand verification small-value test (p=23, g=5).
"""
import pytest
from algorithms.elgamal import (
    generate_elgamal_keys, elgamal_encrypt, elgamal_decrypt,
    elgamal_sign, elgamal_verify,
    is_prime_miller_rabin, modular_inverse, extended_gcd,
    custom_hash, generate_safe_prime
)


# 1. Mathematical primitives

def test_extended_gcd_basic():
    gcd, x, y = extended_gcd(48, 18)
    assert gcd == 6
    assert 48 * x + 18 * y == gcd


def test_extended_gcd_coprime():
    gcd, x, y = extended_gcd(35, 64)
    assert gcd == 1
    assert 35 * x + 64 * y == 1


def test_modular_inverse_known():
    """6^(-1) mod 23 = 4."""
    assert modular_inverse(6, 23) == 4


def test_modular_inverse_known_2():
    """3^(-1) mod 7 = 5."""
    assert modular_inverse(3, 7) == 5


def test_modular_inverse_large():
    p = 23
    for a in range(1, p):
        inv = modular_inverse(a, p)
        assert (a * inv) % p == 1


def test_miller_rabin_known_primes():
    for p in [2, 3, 5, 7, 11, 13, 17, 19, 23, 97, 997, 7919]:
        assert is_prime_miller_rabin(p), f"{p} should be prime"


def test_miller_rabin_known_composites():
    for n in [4, 6, 8, 9, 10, 15, 21, 25, 49, 100, 561]:
        assert not is_prime_miller_rabin(n), f"{n} should not be prime"


def test_custom_hash_deterministic():
    data = b"CryptoVault test message"
    h1 = custom_hash(data)
    h2 = custom_hash(data)
    assert h1 == h2


def test_custom_hash_different_inputs():
    h1 = custom_hash(b"message one")
    h2 = custom_hash(b"message two")
    assert h1 != h2


def test_custom_hash_is_integer():
    h = custom_hash(b"test")
    assert isinstance(h, int)
    assert h >= 0


# 2. Handwritten verification test (p=23, g=5)

def test_small_example_key_generation():
    """Verify: y = g^x mod p = 5^6 mod 23 = 8"""
    p, g, x = 23, 5, 6
    y = pow(g, x, p)
    assert y == 8, f"Expected y=8, got {y}"


def test_small_example_encryption():
    """Verify: encrypt m=10 with k=3: c1=10, c2=14"""
    p, g, y = 23, 5, 8
    m, k = 10, 3
    c1 = pow(g, k, p)
    c2 = (m * pow(y, k, p)) % p
    assert c1 == 10, f"Expected c1=10, got {c1}"
    assert c2 == 14, f"Expected c2=14, got {c2}"


def test_small_example_decryption():
    """Verify: decrypt (c1=10, c2=14) with x=6: recover m=10"""
    p, g, x = 23, 5, 6
    c1, c2 = 10, 14
    s = pow(c1, x, p)
    assert s == 6, f"Expected s=6, got {s}"
    s_inv = modular_inverse(s, p)
    assert s_inv == 4, f"Expected s_inv=4, got {s_inv}"
    m = (c2 * s_inv) % p
    assert m == 10, f"Expected m=10, got {m}"


# 3. Full key generation

@pytest.fixture(scope='module')
def keys_256():
    """Generate once for the whole module (256-bit for speed)."""
    return generate_elgamal_keys(bits=256)


def test_key_generation_types(keys_256):
    pub, priv = keys_256
    p, g, y = pub
    assert isinstance(p, int) and isinstance(g, int) and isinstance(y, int)


def test_key_generation_prime(keys_256):
    pub, priv = keys_256
    p = pub[0]
    assert is_prime_miller_rabin(p)


def test_key_generation_g_in_range(keys_256):
    pub, priv = keys_256
    p, g, y = pub
    assert 2 <= g <= p - 2


def test_key_generation_y_correct(keys_256):
    """y must equal g^x mod p."""
    pub, priv = keys_256
    p, g, y = pub
    _, _, x = priv
    assert pow(g, x, p) == y


# 4. Encryption / decryption

def test_roundtrip_small_message(keys_256):
    pub, priv = keys_256
    for m in [1, 42, 1000, 99999]:
        c1, c2 = elgamal_encrypt(m, pub)
        recovered = elgamal_decrypt(c1, c2, priv)
        assert recovered == m


def test_different_encryptions_differ(keys_256):
    """Same message encrypted twice should differ (random k)."""
    pub, priv = keys_256
    m = 12345
    ct1 = elgamal_encrypt(m, pub)
    ct2 = elgamal_encrypt(m, pub)
    assert ct1 != ct2


# 5. Digital signatures

def test_signature_valid(keys_256):
    pub, priv = keys_256
    msg = b"Transfer 500 to account 007"
    sig = elgamal_sign(msg, priv)
    assert elgamal_verify(msg, sig, pub) is True


def test_signature_tampered_message(keys_256):
    pub, priv = keys_256
    msg = b"Transfer 500 to account 007"
    tampered = b"Transfer 9999 to account 007"
    sig = elgamal_sign(msg, priv)
    assert elgamal_verify(tampered, sig, pub) is False


def test_signature_wrong_key():
    pub1, priv1 = generate_elgamal_keys(bits=256)
    pub2, priv2 = generate_elgamal_keys(bits=256)
    msg = b"Important message"
    sig = elgamal_sign(msg, priv1)
    assert elgamal_verify(msg, sig, pub2) is False


def test_signature_empty_message(keys_256):
    pub, priv = keys_256
    msg = b""
    sig = elgamal_sign(msg, priv)
    assert elgamal_verify(msg, sig, pub) is True
