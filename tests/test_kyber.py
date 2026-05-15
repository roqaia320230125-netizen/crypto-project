"""
Tests for the Kyber-512 simplified KEM implementation.
"""
import os
import pytest
from algorithms.kyber import (
    KyberKEM, kyber_keygen, kyber_encapsulate, kyber_decapsulate,
    poly_add, poly_sub, poly_mul, poly_reduce,
    encode_message, decode_message,
    KYBER_N, KYBER_Q
)


# 1. Polynomial arithmetic

def test_poly_add_zeros():
    a = [0] * KYBER_N
    b = [0] * KYBER_N
    assert poly_add(a, b) == [0] * KYBER_N


def test_poly_add_basic():
    a = [1] + [0] * (KYBER_N - 1)
    b = [2] + [0] * (KYBER_N - 1)
    c = poly_add(a, b)
    assert c[0] == 3
    assert all(v == 0 for v in c[1:])


def test_poly_add_mod_q():
    """Addition must stay in [0, q)."""
    a = [KYBER_Q - 1] + [0] * (KYBER_N - 1)
    b = [1] + [0] * (KYBER_N - 1)
    c = poly_add(a, b)
    assert c[0] == 0


def test_poly_sub_basic():
    a = [5] + [0] * (KYBER_N - 1)
    b = [3] + [0] * (KYBER_N - 1)
    c = poly_sub(a, b)
    assert c[0] == 2


def test_poly_sub_wrap():
    """Subtraction must not go negative."""
    a = [0] + [0] * (KYBER_N - 1)
    b = [1] + [0] * (KYBER_N - 1)
    c = poly_sub(a, b)
    assert c[0] == KYBER_Q - 1


def test_poly_mul_1_times_1():
    """1 * 1 = 1."""
    a = [1] + [0] * (KYBER_N - 1)
    b = [1] + [0] * (KYBER_N - 1)
    c = poly_mul(a, b)
    assert c[0] == 1
    assert all(v == 0 for v in c[1:])


def test_poly_mul_x_times_x():
    """x * x = x^2."""
    a = [0, 1] + [0] * (KYBER_N - 2)
    b = [0, 1] + [0] * (KYBER_N - 2)
    c = poly_mul(a, b)
    assert c[0] == 0
    assert c[1] == 0
    assert c[2] == 1
    assert all(v == 0 for v in c[3:])


def test_poly_mul_x255_times_x_wraps():
    """x^255 * x = x^256 == -1 mod (x^256+1)."""
    a = [0] * KYBER_N
    a[255] = 1
    b = [0] * KYBER_N
    b[1] = 1
    c = poly_mul(a, b)
    assert c[0] == KYBER_Q - 1
    assert all(v == 0 for v in c[1:])


def test_poly_reduce():
    a = [KYBER_Q + 5, -1 % KYBER_Q, KYBER_Q * 2]
    r = poly_reduce(a)
    assert all(0 <= v < KYBER_Q for v in r)


# 2. Message encode / decode

def test_encode_decode_all_zeros():
    msg = bytes(32)
    poly = encode_message(msg)
    msg2 = decode_message(poly)
    assert msg == msg2


def test_encode_decode_all_ones():
    msg = bytes([0xFF] * 32)
    poly = encode_message(msg)
    msg2 = decode_message(poly)
    assert msg == msg2


def test_encode_decode_random():
    for _ in range(20):
        msg = os.urandom(32)
        poly = encode_message(msg)
        msg2 = decode_message(poly)
        assert msg == msg2, 'encode/decode roundtrip failed'


def test_encode_bit_0_maps_to_near_0():
    msg = bytes(32)
    poly = encode_message(msg)
    for c in poly[:256]:
        assert c == 0 or c < KYBER_Q // 4


def test_encode_bit_1_maps_to_near_qhalf():
    msg = bytes([0xFF] * 32)
    poly = encode_message(msg)
    half = KYBER_Q // 2
    for c in poly[:256]:
        assert abs(c - half) <= 2


# 3. Key generation

def test_keygen_structure():
    pk, sk = kyber_keygen()
    rho, b = pk
    (s,) = sk
    assert len(rho) == 32
    assert len(b) == 2
    assert len(s) == 2
    assert len(b[0]) == KYBER_N
    assert len(s[0]) == KYBER_N


def test_keygen_coefficients_in_range():
    pk, sk = kyber_keygen()
    rho, b = pk
    for poly in b:
        assert all(0 <= c < KYBER_Q for c in poly)


def test_secret_key_small_coefficients():
    """Secret key coefficients should be small (CBD).
    """
    pk, sk = kyber_keygen()
    (s,) = sk
    for poly in s:
        for c in poly:
            reduced = c if c <= KYBER_Q // 2 else c - KYBER_Q
            assert abs(reduced) <= 10


def test_two_keygens_differ():
    pk1, _ = kyber_keygen()
    pk2, _ = kyber_keygen()
    assert pk1[0] != pk2[0]


# 4. Encapsulate / decapsulate

def test_encapsulate_output_types():
    pk, sk = kyber_keygen()
    ct, ss = kyber_encapsulate(pk)
    assert isinstance(ct, bytes)
    assert isinstance(ss, bytes)
    assert len(ss) == 32


def test_encapsulate_ciphertext_size():
    pk, sk = kyber_keygen()
    ct, _ = kyber_encapsulate(pk)
    assert len(ct) == 768


@pytest.mark.parametrize('trial', range(30))
def test_roundtrip(trial):
    pk, sk = kyber_keygen()
    ct, ss_enc = kyber_encapsulate(pk)
    ss_dec = kyber_decapsulate(ct, sk)
    assert ss_enc == ss_dec, f"Trial {trial}: shared secrets differ"


def test_wrong_key_gives_wrong_secret():
    pk1, sk1 = kyber_keygen()
    pk2, sk2 = kyber_keygen()
    ct, ss_correct = kyber_encapsulate(pk1)
    ss_wrong = kyber_decapsulate(ct, sk2)
    assert ss_correct != ss_wrong


def test_100_roundtrip_success_rate():
    successes = 0
    for _ in range(100):
        pk, sk = kyber_keygen()
        ct, ss1 = kyber_encapsulate(pk)
        ss2 = kyber_decapsulate(ct, sk)
        if ss1 == ss2:
            successes += 1
    assert successes >= 98, f"Only {successes}/100 succeeded"
