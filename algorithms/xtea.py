"""
algorithms/xtea.py — XTEA cipher + CBC mode (from scratch)
No cryptographic libraries. Only struct, os, time.
"""
import struct, os, time
from typing import List, Optional
from monitor.event_bus import get_event_bus

__all__ = ['XTEACipher', 'xtea_encrypt_cbc', 'xtea_decrypt_cbc']


class XTEACipher:
    BLOCK_SIZE = 8
    KEY_SIZE   = 16
    ROUNDS     = 32
    DELTA      = 0x9E3779B9
    MOD        = 2 ** 32

    def __init__(self, key: bytes):
        if len(key) != self.KEY_SIZE:
            raise ValueError(f"XTEA key must be {self.KEY_SIZE} bytes")
        self.key       = key
        # Little-endian: key[0..3]=k[0], key[4..7]=k[1], key[8..11]=k[2], key[12..15]=k[3]
        self.key_words = list(struct.unpack('<4I', key))
        try:
            get_event_bus().emit({
                'type': 'KEY_GEN', 'algorithm': 'XTEA-CBC',
                'timestamp': time.time(), 'session_id': None,
                'data': {'key_hex': key.hex(),
                         'key_words': [hex(w) for w in self.key_words],
                         'delta_hex': hex(self.DELTA)}
            })
        except Exception:
            pass

    # ------------------------------------------------------------------
    # PKCS#7 padding
    # ------------------------------------------------------------------
    def _pad(self, data: bytes) -> bytes:
        pad_len = self.BLOCK_SIZE - (len(data) % self.BLOCK_SIZE)
        return data + bytes([pad_len] * pad_len)

    def _unpad(self, data: bytes) -> bytes:
        pad_len = data[-1]
        if not (1 <= pad_len <= self.BLOCK_SIZE):
            raise ValueError(f"Bad PKCS#7 pad: {pad_len}")
        if data[-pad_len:] != bytes([pad_len] * pad_len):
            raise ValueError("PKCS#7 padding corrupted")
        return data[:-pad_len]

    # ------------------------------------------------------------------
    # Block-level encrypt / decrypt
    # ------------------------------------------------------------------
    def encrypt_block(self, block: bytes) -> bytes:
        """
        Encrypt one 8-byte block.

        Each of the 32 cycles:
            v0 += (((v1<<4) ^ (v1>>5)) + v1) ^ (sum_ + k[sum_ & 3])
            sum_  = (sum_ + DELTA) mod 2^32
            v1 += (((v0<<4) ^ (v0>>5)) + v0) ^ (sum_ + k[(sum_>>11) & 3])

        Captures first-4-cycle trace for Algorithm Inspector panel.
        """
        assert len(block) == self.BLOCK_SIZE
        k = self.key_words
        v0, v1 = struct.unpack('<II', block)
        s = 0
        round_trace = []   # (hex(sum_), hex(v0), hex(v1)) per cycle

        for i in range(self.ROUNDS):
            v0 = (v0 + ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) % self.MOD
            s  = (s  + self.DELTA) % self.MOD
            v1 = (v1 + ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) % self.MOD
            if i < 4:
                round_trace.append((hex(s), hex(v0), hex(v1)))

        try:
            get_event_bus().emit({
                'type': 'ENCRYPT_BLOCK', 'algorithm': 'XTEA-CBC',
                'timestamp': time.time(), 'session_id': None,
                'data': {'delta_hex': hex(self.DELTA),
                         'round_trace': round_trace}
            })
        except Exception:
            pass

        return struct.pack('<II', v0, v1)

    def decrypt_block(self, block: bytes) -> bytes:
        """
        Decrypt one 8-byte block.

        Sum starts at DELTA*32 = 0xC6EF3720, decremented each cycle:
            v1 -= (((v0<<4) ^ (v0>>5)) + v0) ^ (sum_ + k[(sum_>>11) & 3])
            sum_  = (sum_ - DELTA) mod 2^32
            v0 -= (((v1<<4) ^ (v1>>5)) + v1) ^ (sum_ + k[sum_ & 3])
        """
        assert len(block) == self.BLOCK_SIZE
        k = self.key_words
        v0, v1 = struct.unpack('<II', block)
        s = (self.DELTA * self.ROUNDS) % self.MOD   # 0xC6EF3720

        for _ in range(self.ROUNDS):
            v1 = (v1 - ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) % self.MOD
            s  = (s  - self.DELTA) % self.MOD
            v0 = (v0 - ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) % self.MOD

        return struct.pack('<II', v0, v1)

    # ------------------------------------------------------------------
    # CBC mode  (IV prepended to ciphertext)
    # ------------------------------------------------------------------
    def encrypt_cbc(self, plaintext: bytes, iv: bytes = None) -> bytes:
        """
        XTEA-CBC encryption.
        Returns: iv (8 bytes) + ciphertext (PKCS#7 padded).
        """
        if iv is None:
            iv = os.urandom(self.BLOCK_SIZE)
        assert len(iv) == self.BLOCK_SIZE

        t0 = time.time()
        padded = self._pad(plaintext)
        prev, ct_blocks = iv, []

        for i in range(0, len(padded), self.BLOCK_SIZE):
            blk   = padded[i:i + self.BLOCK_SIZE]
            xored = bytes(a ^ b for a, b in zip(blk, prev))
            enc   = self.encrypt_block(xored)
            ct_blocks.append(enc)
            prev  = enc

        ciphertext = iv + b''.join(ct_blocks)

        try:
            get_event_bus().emit({
                'type': 'ENCRYPT', 'algorithm': 'XTEA-CBC',
                'timestamp': time.time(), 'session_id': None,
                'data': {
                    'key_hex': self.key.hex(),
                    'iv_hex': iv.hex(),
                    'delta_hex': hex(self.DELTA),
                    'plaintext_preview': plaintext[:16].hex() + '...',
                    'ciphertext_hex': ciphertext[8:24].hex() + '...',
                    'plaintext_len': len(plaintext),
                    'ciphertext_len': len(ciphertext),
                    'time_ms': (time.time() - t0) * 1000,
                    'rounds': self.ROUNDS,
                }
            })
        except Exception:
            pass

        return ciphertext

    def decrypt_cbc(self, ciphertext: bytes) -> bytes:
        """
        XTEA-CBC decryption.
        Expects: iv (8 bytes) prepended to ciphertext blocks.
        """
        iv   = ciphertext[:self.BLOCK_SIZE]
        data = ciphertext[self.BLOCK_SIZE:]
        assert len(data) % self.BLOCK_SIZE == 0

        t0 = time.time()
        prev, pt_blocks = iv, []

        for i in range(0, len(data), self.BLOCK_SIZE):
            blk   = data[i:i + self.BLOCK_SIZE]
            dec   = self.decrypt_block(blk)
            plain = bytes(a ^ b for a, b in zip(dec, prev))
            pt_blocks.append(plain)
            prev  = blk

        plaintext = self._unpad(b''.join(pt_blocks))

        try:
            get_event_bus().emit({
                'type': 'DECRYPT', 'algorithm': 'XTEA-CBC',
                'timestamp': time.time(), 'session_id': None,
                'data': {
                    'key_hex': self.key.hex(),
                    'iv_hex': iv.hex(),
                    'delta_hex': hex(self.DELTA),
                    'ciphertext_len': len(ciphertext),
                    'plaintext_len': len(plaintext),
                    'time_ms': (time.time() - t0) * 1000,
                    'rounds': self.ROUNDS,
                }
            })
        except Exception:
            pass

        return plaintext


# ---------------------------------------------------------------------------
# Module-level convenience functions
# ---------------------------------------------------------------------------
def xtea_encrypt_cbc(plaintext: bytes, key: bytes) -> bytes:
    """Encrypt with XTEA-CBC. Returns IV (8 bytes) + ciphertext."""
    return XTEACipher(key).encrypt_cbc(plaintext)


def xtea_decrypt_cbc(ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt with XTEA-CBC. IV must be prepended to ciphertext."""
    return XTEACipher(key).decrypt_cbc(ciphertext)


def generate_key() -> bytes:
    return os.urandom(XTEACipher.KEY_SIZE)


# =============================================================================
# HANDWRITTEN VERIFICATION EXAMPLE — XTEA (2 iterations only)
# =============================================================================
# Key words (little-endian 32-bit): k = [0x00000001, 0x00000002,
#                                         0x00000003, 0x00000004]
# Key bytes: struct.pack('<4I', 1, 2, 3, 4)
#          = 01 00 00 00  02 00 00 00  03 00 00 00  04 00 00 00
#
# Plaintext block: v0 = 0x00000001,  v1 = 0x00000002
# DELTA = 0x9E3779B9
#
# ── ITERATION 1 (i=0) ─────────────────────────────────────────────────────
#
#   sum_ starts at 0
#
#   Compute v0:
#     inner  = ((v1 << 4) ^ (v1 >> 5)) + v1
#            = ((0x2 << 4) ^ (0x2 >> 5)) + 0x2
#            = (0x20 ^ 0x00) + 0x2
#            = 0x20 + 0x2 = 0x22
#     xor_part = sum_ + k[sum_ & 3] = 0 + k[0] = 0 + 0x1 = 0x1
#     v0_new   = (v0 + (inner ^ xor_part)) mod 2^32
#              = (0x1 + (0x22 ^ 0x1)) mod 2^32
#              = (0x1 + 0x23) mod 2^32
#              = 0x24
#
#   Update sum_:
#     sum_ = (0 + 0x9E3779B9) mod 2^32 = 0x9E3779B9
#
#   Compute v1:
#     inner  = ((v0_new << 4) ^ (v0_new >> 5)) + v0_new
#            = ((0x24 << 4) ^ (0x24 >> 5)) + 0x24
#            = (0x240 ^ 0x1) + 0x24
#            = 0x241 + 0x24 = 0x265
#     key_idx  = (sum_ >> 11) & 3
#              = (0x9E3779B9 >> 11) & 3
#              = 0x13C6EF3 & 3 = 3
#     xor_part = sum_ + k[3] = 0x9E3779B9 + 0x4 = 0x9E3779BD
#     v1_new   = (v1 + (0x265 ^ 0x9E3779BD)) mod 2^32
#              = (0x2 + 0x9E377BD8) mod 2^32
#              = 0x9E377BDA
#
#   After iteration 1:  v0 = 0x00000024,  v1 = 0x9E377BDA
#
# ── ITERATION 2 (i=1) ─────────────────────────────────────────────────────
#
#   sum_ = 0x9E3779B9
#
#   Compute v0:
#     inner  = ((v1 << 4) ^ (v1 >> 5)) + v1
#            = ((0x9E377BDA << 4) ^ (0x9E377BDA >> 5)) + 0x9E377BDA
#            (all arithmetic mod 2^32)
#            = (0xE377BDA0 ^ 0x04F1BBDE) + 0x9E377BDA
#            = 0xEC066E7E + 0x9E377BDA  mod 2^32
#            = 0x8A3DEA58
#     key_idx  = sum_ & 3 = 0x9E3779B9 & 3 = 1
#     xor_part = sum_ + k[1] = 0x9E3779B9 + 0x2 = 0x9E3779BB
#     v0_new   = (0x24 + (0x8A3DEA58 ^ 0x9E3779BB)) mod 2^32
#              = (0x24 + 0x140A93E3) mod 2^32
#              = 0x140A9407
#
#   Update sum_:
#     sum_ = (0x9E3779B9 + 0x9E3779B9) mod 2^32 = 0x3C6EF372
#
#   Compute v1:
#     inner  = ((v0_new<<4)^(v0_new>>5)) + v0_new  [continue on paper]
#     key_idx = (0x3C6EF372 >> 11) & 3 = ...
#     v1_new  = (0x9E377BDA + (inner ^ xor_part)) mod 2^32
#
#   [Continue remaining 30 iterations on paper for full encryption]
#
# Verification:
#   After all 32 iterations → ciphertext (v0, v1)
#   Decryption: start sum_ = 0x9E3779B9 * 32 mod 2^32 = 0xC6EF3720
#   Run 32 reverse iterations → recover original v0=0x1, v1=0x2  ✓
# =============================================================================
