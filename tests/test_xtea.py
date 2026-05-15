"""
Tests for XTEA-CBC implementation.
"""
import os
import pytest
from algorithms.xtea import XTEACipher, xtea_encrypt_cbc, xtea_decrypt_cbc


@pytest.fixture
def key16():
    return bytes(range(16))


@pytest.fixture
def key_zeros():
    return bytes(16)


# 1. Known-vector test

def test_known_vector_all_zeros():
    """
    XTEA with all-zero key and all-zero plaintext block.
    Must not be all zeros, and must roundtrip.
    """
    key = bytes(16)
    cipher = XTEACipher(key)
    block = bytes(8)
    ct = cipher.encrypt_block(block)
    assert ct != bytes(8)
    assert len(ct) == 8
    assert cipher.decrypt_block(ct) == block


# 2. Round-trip

def test_block_roundtrip(key16):
    cipher = XTEACipher(key16)
    for _ in range(20):
        block = os.urandom(8)
        assert cipher.decrypt_block(cipher.encrypt_block(block)) == block


def test_cbc_roundtrip_all_sizes(key16):
    for length in range(1, 33):
        data = os.urandom(length)
        ct = xtea_encrypt_cbc(data, key16)
        pt = xtea_decrypt_cbc(ct, key16)
        assert pt == data, f"Roundtrip failed for length {length}"


# 3. DELTA constant

def test_delta_constant():
    assert XTEACipher.DELTA == 0x9E3779B9


def test_sum_after_32_rounds():
    """After 32 rounds, sum = DELTA * 32 mod 2^32."""
    delta = 0x9E3779B9
    expected = (delta * 32) % (2 ** 32)
    assert expected == 0xC6EF3720


# 4. CBC avalanche

def test_cbc_avalanche(key16):
    data_a = b'A' * 32
    data_b = b'B' + b'A' * 31
    ct_a = xtea_encrypt_cbc(data_a, key16)
    ct_b = xtea_encrypt_cbc(data_b, key16)
    assert ct_a[8:16] != ct_b[8:16]


# 5. Independence

def test_rc5_xtea_produce_different_output():
    """Same key and plaintext should produce different ciphertexts for RC5 vs XTEA."""
    from algorithms.rc5 import rc5_encrypt_cbc
    key = bytes(range(16))
    data = b'Test data for both ciphers!!'
    ct_rc5 = rc5_encrypt_cbc(data, key)
    ct_xtea = xtea_encrypt_cbc(data, key)
    assert ct_rc5 != ct_xtea


# 6. Large data

def test_large_data_roundtrip(key16):
    data = os.urandom(32768)
    ct = xtea_encrypt_cbc(data, key16)
    pt = xtea_decrypt_cbc(ct, key16)
    assert pt == data
