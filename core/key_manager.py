"""
core/key_manager.py
===================
Manages the full lifecycle of cryptographic keys.
"""

import os
import time
import threading
from dataclasses import dataclass
from typing import Optional, Dict

from monitor.event_bus import get_event_bus

__all__ = ['KeyManager', 'derive_session_key', 'get_key_manager']

ROTATION_THRESHOLD = 100


@dataclass
class SessionKeyRecord:
    """Holds the current key state for one active session."""
    session_id: str
    symmetric_key: bytes
    algorithm: str
    created_at: float
    message_count: int = 0
    rotation_count: int = 0
    rotation_threshold: int = ROTATION_THRESHOLD

    def to_dict(self) -> dict:
        """JSON-serializable representation for monitor dashboard."""
        return {
            'session_id': self.session_id,
            'key_hex': self.symmetric_key.hex(),
            'algorithm': self.algorithm,
            'created_at': self.created_at,
            'age_seconds': time.time() - self.created_at,
            'message_count': self.message_count,
            'rotation_count': self.rotation_count,
            'messages_until_rotation': self.rotation_threshold - self.message_count,
        }


class KeyManager:
    """Manages cryptographic key lifecycle for all active sessions."""

    def __init__(self):
        self._sessions: Dict[str, SessionKeyRecord] = {}
        self._lock = threading.RLock()

    # ------------------------------------------------------------------
    # Key generation
    # ------------------------------------------------------------------

    def generate_session_id(self) -> str:
        """Generate a unique 8-character hex session ID."""
        return os.urandom(4).hex()

    def generate_symmetric_key(self, algorithm: str = 'RC5') -> bytes:
        """Generate a fresh 16-byte symmetric key for RC5 or XTEA."""
        key = os.urandom(16)
        get_event_bus().emit('KEY_GEN', algorithm,
            key_hex=key.hex(),
            key_len_bytes=16,
            purpose='session_symmetric_key'
        )
        return key

    def generate_elgamal_key_pair(self, bits: int = 512):
        """Generate a fresh ElGamal key pair."""
        from algorithms.elgamal import generate_elgamal_keys
        t0 = time.perf_counter()
        pub, priv = generate_elgamal_keys(bits=bits)
        elapsed = time.perf_counter() - t0
        get_event_bus().emit('KEY_GEN', 'ElGamal',
            bits=bits,
            p_preview=hex(pub[0])[:18] + '...',
            generation_time_ms=elapsed * 1000
        )
        return pub, priv

    def generate_kyber_key_pair(self):
        """Generate a fresh Kyber-512 key pair."""
        from algorithms.kyber import kyber_keygen
        t0 = time.perf_counter()
        pub, priv = kyber_keygen()
        elapsed = time.perf_counter() - t0
        get_event_bus().emit('KEY_GEN', 'Kyber-512',
            time_ms=elapsed * 1000
        )
        return pub, priv

    # ------------------------------------------------------------------
    # Key derivation
    # ------------------------------------------------------------------

    def derive_session_key(self, shared_secret: bytes, context: str,
                           length: int = 16) -> bytes:
        """
        Derive a symmetric key from a shared secret using a custom KDF.
        """
        material = shared_secret + context.encode('utf-8') + bytes([length])
        result = bytearray(length)
        for i, byte in enumerate(material):
            result[i % length] ^= byte
        for round_n in range(5):
            result = bytearray(
                (b * 167 + i * 31 + round_n * 7) % 256
                for i, b in enumerate(result)
            )
        derived = bytes(result)
        get_event_bus().emit('KEY_GEN', 'KDF',
            context=context,
            input_len=len(shared_secret),
            output_hex=derived.hex()
        )
        return derived

    # ------------------------------------------------------------------
    # Session management
    # ------------------------------------------------------------------

    def create_session(self, session_id: str = None,
                       algorithm: str = 'RC5',
                       symmetric_key: bytes = None) -> SessionKeyRecord:
        """Create a new session with a provided or freshly generated key."""
        with self._lock:
            if session_id is None:
                session_id = self.generate_session_id()
            while session_id in self._sessions:
                session_id = self.generate_session_id()
            key = symmetric_key if symmetric_key else self.generate_symmetric_key(algorithm)
            record = SessionKeyRecord(
                session_id=session_id,
                symmetric_key=key,
                algorithm=algorithm,
                created_at=time.time(),
            )
            self._sessions[session_id] = record

        get_event_bus().emit('SESSION_START', algorithm,
            session_id=session_id,
            key_hex=key.hex()
        )
        return record

    def get_session(self, session_id: str) -> Optional[SessionKeyRecord]:
        with self._lock:
            return self._sessions.get(session_id)

    def record_message(self, session_id: str) -> bool:
        """Increment message count. Returns True if rotation occurred."""
        with self._lock:
            record = self._sessions.get(session_id)
            if not record:
                return False
            record.message_count += 1
            if record.message_count >= record.rotation_threshold:
                self._rotate_key(session_id, record)
                return True
            return False

    def _rotate_key(self, session_id: str, record: SessionKeyRecord):
        """Generate a new key for the session."""
        old_key_hex = record.symmetric_key.hex()
        record.symmetric_key = os.urandom(16)
        record.message_count = 0
        record.rotation_count += 1
        get_event_bus().emit('KEY_ROTATE', record.algorithm,
            session_id=session_id,
            old_key_preview=old_key_hex[:8] + '...',
            new_key_hex=record.symmetric_key.hex(),
            rotation_number=record.rotation_count
        )

    def force_rotate(self, session_id: str) -> bool:
        """Manually trigger key rotation for a session."""
        with self._lock:
            record = self._sessions.get(session_id)
            if not record:
                return False
            self._rotate_key(session_id, record)
            return True

    def end_session(self, session_id: str):
        """Remove a session and emit SESSION_END event."""
        with self._lock:
            record = self._sessions.pop(session_id, None)
        if record:
            get_event_bus().emit('SESSION_END', record.algorithm,
                session_id=session_id,
                total_messages=record.message_count,
                total_rotations=record.rotation_count,
                duration_seconds=time.time() - record.created_at
            )

    def get_all_sessions(self) -> list:
        """Return all active sessions as a list of dicts."""
        with self._lock:
            return [r.to_dict() for r in self._sessions.values()]


_key_manager_instance: Optional[KeyManager] = None
_km_lock = threading.Lock()


def get_key_manager() -> KeyManager:
    global _key_manager_instance
    if _key_manager_instance is None:
        with _km_lock:
            if _key_manager_instance is None:
                _key_manager_instance = KeyManager()
    return _key_manager_instance


def derive_session_key(shared_secret: bytes, context: str,
                       length: int = 16) -> bytes:
    """Module-level KDF convenience wrapper."""
    return get_key_manager().derive_session_key(shared_secret, context, length)
