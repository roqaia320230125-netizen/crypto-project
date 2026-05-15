"""
storage/file_vault.py
=====================
FileVault: Encrypt and decrypt files at rest using RC5-CBC or XTEA-CBC.
Custom binary file format with header.

File format (.cvault):
  Bytes 0-7:   Magic: b'CVAULT01'
  Bytes 8-11:  Algorithm: b'RC5 ' or b'XTEA'
  Bytes 12-27: IV (16 bytes, padded to 16 even though block is 8)
  Bytes 28-31: Original file size (uint32 big-endian)
  Bytes 32+:   Encrypted data (PKCS#7 padded)
"""

import struct
import time
from typing import Dict

from algorithms.rc5 import rc5_encrypt_cbc, rc5_decrypt_cbc
from algorithms.xtea import xtea_encrypt_cbc, xtea_decrypt_cbc
from monitor.event_bus import get_event_bus

MAGIC = b'CVAULT01'
HEADER_SIZE = 32
ALGO_RC5 = 0x01
ALGO_XTEA = 0x02

__all__ = [
    'encrypt_file', 'decrypt_file', 'FileVault',
    'MAGIC', 'HEADER_SIZE', 'ALGO_RC5', 'ALGO_XTEA',
]


def encrypt_file(input_path: str, output_path: str,
                 key: bytes, algorithm: str = 'RC5') -> Dict[str, float]:
    """
    Encrypt a file. Returns performance stats.
    """
    if algorithm not in ('RC5', 'XTEA'):
        raise ValueError(f"Unknown algorithm: {algorithm}")
    if len(key) != 16:
        raise ValueError('Key must be 16 bytes')

    with open(input_path, 'rb') as f:
        plaintext = f.read()

    original_size = len(plaintext)
    t0 = time.perf_counter()

    encrypt_fn = rc5_encrypt_cbc if algorithm == 'RC5' else xtea_encrypt_cbc
    encrypted = encrypt_fn(plaintext, key)

    elapsed = time.perf_counter() - t0

    algo_bytes = b'RC5 ' if algorithm == 'RC5' else b'XTEA'
    iv = encrypted[:8]
    iv_padded = iv + b'\x00' * 8

    header = MAGIC + algo_bytes + iv_padded + struct.pack('>I', original_size)
    if len(header) != HEADER_SIZE:
        raise ValueError('Invalid header size')

    with open(output_path, 'wb') as f:
        f.write(header)
        f.write(encrypted)

    output_size = HEADER_SIZE + len(encrypted)
    throughput = (original_size / 1024 / 1024) / elapsed if elapsed > 0 else 0.0

    stats = {
        'input_size': original_size,
        'output_size': output_size,
        'algorithm': algorithm,
        'time_ms': elapsed * 1000,
        'throughput_mbps': throughput,
        'overhead_bytes': output_size - original_size,
        'key_hex': key.hex(),
    }
    event_data = {k: v for k, v in stats.items() if k != 'algorithm'}
    get_event_bus().emit('FILE_ENCRYPT', algorithm, **event_data)
    return stats


def decrypt_file(input_path: str, output_path: str, key: bytes) -> Dict[str, float]:
    """Decrypt a .cvault file. Reads algorithm from header."""
    if len(key) != 16:
        raise ValueError('Key must be 16 bytes')

    with open(input_path, 'rb') as f:
        header = f.read(HEADER_SIZE)
        encrypted = f.read()

    magic = header[0:8]
    if magic != MAGIC:
        raise ValueError(f"Not a CVAULT file: {magic}")

    algo_bytes = header[8:12]
    algorithm = 'RC5' if algo_bytes == b'RC5 ' else 'XTEA'
    original_size = struct.unpack('>I', header[28:32])[0]

    t0 = time.perf_counter()
    decrypt_fn = rc5_decrypt_cbc if algorithm == 'RC5' else xtea_decrypt_cbc
    plaintext = decrypt_fn(encrypted, key)
    elapsed = time.perf_counter() - t0

    plaintext = plaintext[:original_size]
    with open(output_path, 'wb') as f:
        f.write(plaintext)

    stats = {
        'output_size': len(plaintext),
        'algorithm': algorithm,
        'time_ms': elapsed * 1000,
    }
    event_data = {k: v for k, v in stats.items() if k != 'algorithm'}
    get_event_bus().emit('FILE_DECRYPT', algorithm, **event_data)
    return stats


class FileVault:
    """Compatibility wrapper with instance-style methods."""

    def encrypt_file(self, input_path: str, output_path: str,
                     key: bytes, algorithm: str = 'RC5') -> Dict[str, float]:
        return encrypt_file(input_path, output_path, key, algorithm)

    def decrypt_file(self, input_path: str, output_path: str, key: bytes) -> Dict[str, float]:
        return decrypt_file(input_path, output_path, key)
