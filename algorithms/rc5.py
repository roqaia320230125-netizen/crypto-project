"""
algorithms/rc5.py — RC5-32/12/16 block cipher + CBC mode (from scratch)
No cryptographic libraries. Only struct, os, time.
"""
import struct, os, time
from typing import List, Optional
from monitor.event_bus import get_event_bus

__all__ = ['RC5Cipher', 'rc5_encrypt_cbc', 'rc5_decrypt_cbc']


class RC5Cipher:
    WORD_SIZE  = 32
    ROUNDS     = 12
    KEY_BYTES  = 16
    BLOCK_SIZE = 8
    P32        = 0xB7E15163
    Q32        = 0x9E3779B9
    MOD        = 2 ** 32

    def __init__(self, key: bytes):
        if len(key) != self.KEY_BYTES:
            raise ValueError(f"RC5 key must be {self.KEY_BYTES} bytes")
        self.key = key
        self.S   = self._key_schedule(key)
        try:
            get_event_bus().emit({'type': 'KEY_SCHEDULE', 'algorithm': 'RC5-32/12/16-CBC',
                'timestamp': time.time(), 'session_id': None,
                'data': {'key_hex': key.hex(), 's_table': [hex(s) for s in self.S]}})
        except Exception:
            pass

    def _rotl(self, x: int, y: int) -> int:
        y = y % self.WORD_SIZE
        return ((x << y) | (x >> (self.WORD_SIZE - y))) & (self.MOD - 1)

    def _rotr(self, x: int, y: int) -> int:
        y = y % self.WORD_SIZE
        return ((x >> y) | (x << (self.WORD_SIZE - y))) & (self.MOD - 1)

    def _key_schedule(self, key: bytes) -> List[int]:
        """
        RC5 key schedule — expands 16-byte key into 26-word S-table.
        Step 1: load key bytes into little-endian 32-bit words L[].
        Step 2: initialise S with P32, P32+Q32, … (arithmetic progression).
        Step 3: mix — 78 iterations interleave A,B into S[] and L[].
        """
        u = self.WORD_SIZE // 8   # 4 bytes per word
        c = self.KEY_BYTES  // u  # 4 words
        L = [0] * c
        for i in range(self.KEY_BYTES - 1, -1, -1):
            L[i // u] = ((L[i // u] << 8) + key[i]) & (self.MOD - 1)

        t = 2 * (self.ROUNDS + 1)  # 26
        S = [0] * t
        S[0] = self.P32
        for idx in range(1, t):
            S[idx] = (S[idx - 1] + self.Q32) % self.MOD

        A = B = ii = jj = 0
        for _ in range(3 * max(t, c)):   # 78 iterations
            S[ii] = self._rotl((S[ii] + A + B) % self.MOD, 3)
            A  = S[ii]
            ii = (ii + 1) % t
            L[jj] = self._rotl((L[jj] + A + B) % self.MOD, (A + B) % 32)
            B  = L[jj]
            jj = (jj + 1) % c
        return S

    def _pad(self, data: bytes) -> bytes:
        rem = len(data) % self.BLOCK_SIZE
        if rem == 0:
            pad_len = self.BLOCK_SIZE
        else:
            pad_len = (self.BLOCK_SIZE - rem) + self.BLOCK_SIZE
        return data + bytes([pad_len] * pad_len)

    def _unpad(self, data: bytes) -> bytes:
        pad_len = data[-1]
        if not (1 <= pad_len <= self.BLOCK_SIZE * 2):
            raise ValueError(f"Bad PKCS#7 pad: {pad_len}")
        if pad_len > len(data):
            raise ValueError("PKCS#7 padding corrupted")
        if data[-pad_len:] != bytes([pad_len] * pad_len):
            raise ValueError("PKCS#7 padding corrupted")
        return data[:-pad_len]

    def encrypt_block(self, block: bytes) -> bytes:
        """Encrypt one 8-byte block; captures per-round (A, B) trace."""
        A, B = struct.unpack('<II', block)
        A = (A + self.S[0]) % self.MOD
        B = (B + self.S[1]) % self.MOD
        round_trace = []
        for i in range(1, self.ROUNDS + 1):
            A = (self._rotl(A ^ B, B % 32) + self.S[2 * i])     % self.MOD
            B = (self._rotl(B ^ A, A % 32) + self.S[2 * i + 1]) % self.MOD
            round_trace.append((hex(A), hex(B)))
        try:
            get_event_bus().emit({'type': 'ENCRYPT_BLOCK', 'algorithm': 'RC5-32/12/16-CBC',
                'timestamp': time.time(), 'session_id': None,
                'data': {'round_values': round_trace,
                         's_table_preview': [hex(s) for s in self.S[:4]]}})
        except Exception:
            pass
        return struct.pack('<II', A, B)

    def decrypt_block(self, block: bytes) -> bytes:
        """Decrypt one 8-byte block — exact reverse of encrypt_block."""
        A, B = struct.unpack('<II', block)
        for i in range(self.ROUNDS, 0, -1):
            B = self._rotr((B - self.S[2 * i + 1]) % self.MOD, A % 32) ^ A
            A = self._rotr((A - self.S[2 * i])     % self.MOD, B % 32) ^ B
        B = (B - self.S[1]) % self.MOD
        A = (A - self.S[0]) % self.MOD
        return struct.pack('<II', A, B)

    def encrypt_cbc(self, plaintext: bytes, iv: bytes = None) -> bytes:
        """
        RC5-CBC encryption.
        Returns: iv (8 bytes) prepended to ciphertext (PKCS#7 padded).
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
            get_event_bus().emit({'type': 'ENCRYPT', 'algorithm': 'RC5-32/12/16-CBC',
                'timestamp': time.time(), 'session_id': None,
                'data': {'key_hex': self.key.hex(), 'iv_hex': iv.hex(),
                         'plaintext_preview': plaintext[:16].hex() + '...',
                         'ciphertext_hex': ciphertext[8:24].hex() + '...',
                         'plaintext_len': len(plaintext),
                         'ciphertext_len': len(ciphertext),
                         'time_ms': (time.time() - t0) * 1000,
                         'rounds': self.ROUNDS,
                         's_table_preview': [hex(s) for s in self.S[:4]]}})
        except Exception:
            pass
        return ciphertext

    def decrypt_cbc(self, ciphertext: bytes) -> bytes:
        """
        RC5-CBC decryption.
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
            get_event_bus().emit({'type': 'DECRYPT', 'algorithm': 'RC5-32/12/16-CBC',
                'timestamp': time.time(), 'session_id': None,
                'data': {'key_hex': self.key.hex(), 'iv_hex': iv.hex(),
                         'ciphertext_len': len(ciphertext),
                         'plaintext_len': len(plaintext),
                         'time_ms': (time.time() - t0) * 1000, 'rounds': self.ROUNDS}})
        except Exception:
            pass
        return plaintext


def rc5_encrypt_cbc(plaintext: bytes, key: bytes) -> bytes:
    """Encrypt with RC5-CBC. Returns IV (8 bytes) + ciphertext."""
    return RC5Cipher(key).encrypt_cbc(plaintext)


def rc5_decrypt_cbc(ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt with RC5-CBC. IV must be prepended to ciphertext."""
    return RC5Cipher(key).decrypt_cbc(ciphertext)


def generate_key() -> bytes:
    return os.urandom(RC5Cipher.KEY_BYTES)


# =============================================================================
# HANDWRITTEN VERIFICATION EXAMPLE — RC5 (tiny: w=16, r=2, b=4)
# =============================================================================
# Parameters: w=16, r=2, b=4 (4-byte key)
# P16 = 0xB7E1,  Q16 = 0x9E37
# Key bytes: [0x12, 0x34, 0x56, 0x78]
#
# STEP 1 — Convert key to L array (u=2, c=2 → L has 2 words):
#   i=3: L[1] = (0      << 8) + 0x78 = 0x0078
#   i=2: L[1] = (0x0078 << 8) + 0x56 = 0x7856
#   i=1: L[0] = (0      << 8) + 0x34 = 0x0034
#   i=0: L[0] = (0x0034 << 8) + 0x12 = 0x3412
#   ⇒  L = [0x3412, 0x7856]
#
# STEP 2 — Initialize S (t = 2*(2+1) = 6 words):
#   S[0] = 0xB7E1
#   S[1] = (0xB7E1 + 0x9E37) mod 2^16 = 0x5618
#   S[2] = (0x5618 + 0x9E37) mod 2^16 = 0xF44F
#   S[3] = (0xF44F + 0x9E37) mod 2^16 = 0x9286
#   S[4] = (0x9286 + 0x9E37) mod 2^16 = 0x30BD
#   S[5] = (0x30BD + 0x9E37) mod 2^16 = 0xCEF4
#
# STEP 3 — Mix (18 iterations; showing first iteration):
#   A=0, B=0, i=0, j=0
#   Iter 0:
#     S[0] = ROTL16((0xB7E1+0+0) mod 2^16, 3)
#           = ROTL16(0xB7E1, 3)
#           = ((0xB7E1<<3) | (0xB7E1>>13)) & 0xFFFF
#           = (0x5BF08 | 0x5) & 0xFFFF = 0xBF0D
#     A=0xBF0D, i=1
#     L[0] = ROTL16((0x3412 + 0xBF0D + 0) mod 2^16, (0xBF0D+0) mod 16)
#           = ROTL16(0xF31F, 13)
#           = ((0xF31F<<13)|(0xF31F>>3)) & 0xFFFF = 0xFFE6 (approx)
#     B=L[0], j=1
#   [Continue 17 more iterations on paper]
#
# ENCRYPTION of block [A=0x0001, B=0x0002] with r=2 (after mixing):
#   Pre-whitening:
#     A = (0x0001 + S[0]) mod 2^16
#     B = (0x0002 + S[1]) mod 2^16
#   Round 1 (i=1):
#     A = ROTL16(A^B, B mod 16) + S[2]  (mod 2^16)
#     B = ROTL16(B^A, A mod 16) + S[3]  (mod 2^16)
#   Round 2 (i=2):
#     A = ROTL16(A^B, B mod 16) + S[4]  (mod 2^16)
#     B = ROTL16(B^A, A mod 16) + S[5]  (mod 2^16)
#   Ciphertext = [A, B] packed little-endian
#
# DECRYPTION: reverse rounds 2→1, subtract S[1] from B, S[0] from A.
# =============================================================================
