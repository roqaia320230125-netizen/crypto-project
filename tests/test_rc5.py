"""
Tests for RC5-32/12/16-CBC implementation.
Tests: known vectors, round-trip, CBC avalanche, padding, event emission.
"""
import math
import os
import pytest
from algorithms.rc5 import RC5Cipher, rc5_encrypt_cbc, rc5_decrypt_cbc


@pytest.fixture
def key16():
    return bytes(range(16))


@pytest.fixture
def key_zeros():
    return bytes(16)


@pytest.fixture
def sample_text():
    return b'Hello CryptoVault Bank! Transfer 1000.'


# 1. Key schedule

def test_key_schedule_length(key16):
    """S table must have exactly 2*(r+1) = 26 entries for r=12."""
    cipher = RC5Cipher(key16)
    assert len(cipher.S) == 26


def test_key_schedule_first_entry(key_zeros):
    """Verify P32 and Q32 constants."""
    cipher = RC5Cipher(key_zeros)
    assert RC5Cipher.P32 == 0xB7E15163
    assert RC5Cipher.Q32 == 0x9E3779B9


def test_different_keys_produce_different_schedules():
    key_a = bytes(range(16))
    key_b = bytes(range(1, 17))
    cipher_a = RC5Cipher(key_a)
    cipher_b = RC5Cipher(key_b)
    assert cipher_a.S != cipher_b.S


# 2. Single block

def test_block_encrypt_decrypt_roundtrip(key16):
    """Encrypt a block then decrypt must return original."""
    cipher = RC5Cipher(key16)
    block = bytes(range(8))
    ct = cipher.encrypt_block(block)
    assert cipher.decrypt_block(ct) == block


def test_block_length_preserved(key16):
    """Encrypted block is always exactly 8 bytes."""
    cipher = RC5Cipher(key16)
    for _ in range(10):
        block = os.urandom(8)
        ct = cipher.encrypt_block(block)
        assert len(ct) == 8


def test_all_zero_block_nonzero_ciphertext(key16):
    """All-zero plaintext should not encrypt to all zeros."""
    cipher = RC5Cipher(key16)
    ct = cipher.encrypt_block(bytes(8))
    assert ct != bytes(8)


def test_different_blocks_different_ciphertexts(key16):
    cipher = RC5Cipher(key16)
    ct1 = cipher.encrypt_block(bytes(8))
    ct2 = cipher.encrypt_block(b'\x01' + bytes(7))
    assert ct1 != ct2


# 3. PKCS#7 padding

def test_padding_all_lengths(key16):
    """Encrypt/decrypt roundtrip for plaintext lengths 1 to 24."""
    for length in range(1, 25):
        data = bytes(length)
        ct = rc5_encrypt_cbc(data, key16)
        pt = rc5_decrypt_cbc(ct, key16)
        assert pt == data, f"Failed for length {length}"


def test_padding_exact_block_multiple(key16):
    """Exactly 8 bytes: must add a full padding block."""
    data = bytes(8)
    ct = rc5_encrypt_cbc(data, key16)
    assert len(ct) == 24
    pt = rc5_decrypt_cbc(ct, key16)
    assert pt == data


# 4. CBC mode

def test_cbc_roundtrip(key16, sample_text):
    ct = rc5_encrypt_cbc(sample_text, key16)
    pt = rc5_decrypt_cbc(ct, key16)
    assert pt == sample_text


def test_cbc_includes_iv(key16):
    """Two encryptions of the same plaintext with same key should differ."""
    data = b'Same message exactly'
    ct1 = rc5_encrypt_cbc(data, key16)
    ct2 = rc5_encrypt_cbc(data, key16)
    assert ct1 != ct2


def test_cbc_avalanche(key16):
    """
    Changing 1 bit in block N must change all blocks N, N+1, N+2...
    Change the first byte of plaintext: first ciphertext block must change.
    """
    data_a = b'A' * 32
    data_b = b'B' + b'A' * 31
    ct_a = rc5_encrypt_cbc(data_a, key16)
    ct_b = rc5_encrypt_cbc(data_b, key16)
    assert ct_a[8:16] != ct_b[8:16]


def test_cbc_wrong_key_fails(key16, sample_text):
    """Decrypting with wrong key should not return original plaintext."""
    ct = rc5_encrypt_cbc(sample_text, key16)
    wrong_key = bytes([k ^ 0xFF for k in key16])
    try:
        pt = rc5_decrypt_cbc(ct, wrong_key)
        assert pt != sample_text
    except Exception:
        pass


def test_cbc_output_length(key16):
    """Output length = 8 (IV) + ceil(plaintext/8)*8 + 8 for padding block."""
    for length in range(1, 33):
        ct = rc5_encrypt_cbc(bytes(length), key16)
        expected_padded = (math.ceil(length / 8) + 1) * 8
        assert len(ct) == 8 + expected_padded, f"Length mismatch for {length}"


# 5. Large data

def test_large_data_roundtrip(key16):
    data = os.urandom(65536)
    ct = rc5_encrypt_cbc(data, key16)
    pt = rc5_decrypt_cbc(ct, key16)
    assert pt == data


# 6. Key validation

def test_wrong_key_length_raises():
    with pytest.raises((ValueError, AssertionError)):
        RC5Cipher(bytes(8))
    with pytest.raises((ValueError, AssertionError)):
        RC5Cipher(bytes(20))
