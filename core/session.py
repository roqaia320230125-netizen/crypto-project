"""
core/session.py
===============
Tracks the full state of a cryptographic session from handshake to teardown.
"""

import time
import threading
from dataclasses import dataclass, field
from typing import Optional

from core.key_manager import get_key_manager
from monitor.event_bus import get_event_bus

__all__ = ['SessionState', 'SessionManager', 'Session', 'SessionRegistry']


@dataclass
class SessionState:
    """Complete state of one encrypted session."""
    session_id: str
    client_address: str
    server_cert: object = None
    client_cert: object = None
    kyber_public_key: object = None
    kyber_private_key: object = None
    shared_secret: bytes = None
    session_key: bytes = None
    algorithm: str = 'RC5'
    handshake_complete: bool = False
    handshake_steps: list = field(default_factory=list)
    handshake_start: float = field(default_factory=time.time)
    messages_sent: int = 0
    messages_received: int = 0


class SessionManager:
    """Manages all active session states."""

    def __init__(self):
        self._sessions = {}
        self._lock = threading.RLock()

    def create_session(self, session_id: str, client_address: str) -> SessionState:
        state = SessionState(session_id=session_id, client_address=client_address)
        with self._lock:
            self._sessions[session_id] = state
        return state

    def get_session(self, session_id: str) -> Optional[SessionState]:
        with self._lock:
            return self._sessions.get(session_id)

    def record_handshake_step(self, session_id: str, step_name: str,
                              details: dict = None):
        """Log a handshake step with timing for the monitor."""
        elapsed = None
        with self._lock:
            state = self._sessions.get(session_id)
            if state:
                elapsed = (time.time() - state.handshake_start) * 1000
                state.handshake_steps.append({
                    'step': step_name,
                    'time_ms': elapsed,
                    'details': details or {},
                })
        get_event_bus().emit('HANDSHAKE_STEP', 'Protocol',
            session_id=session_id,
            step=step_name,
            elapsed_ms=elapsed,
            **(details or {})
        )

    def complete_handshake(self, session_id: str):
        total_ms = None
        with self._lock:
            state = self._sessions.get(session_id)
            if state:
                state.handshake_complete = True
                total_ms = (time.time() - state.handshake_start) * 1000
        get_event_bus().emit('HANDSHAKE_STEP', 'Protocol',
            session_id=session_id,
            step='HANDSHAKE_COMPLETE',
            total_ms=total_ms
        )

    def end_session(self, session_id: str):
        with self._lock:
            self._sessions.pop(session_id, None)
        get_key_manager().end_session(session_id)

    def get_all_states(self) -> list:
        with self._lock:
            return [
                {
                    'session_id': s.session_id,
                    'client': s.client_address,
                    'algorithm': s.algorithm,
                    'handshake_complete': s.handshake_complete,
                    'messages_sent': s.messages_sent,
                    'messages_received': s.messages_received,
                    'handshake_steps': s.handshake_steps,
                    'session_key_hex': s.session_key.hex() if s.session_key else None,
                }
                for s in self._sessions.values()
            ]


# Compatibility aliases
Session = SessionState
SessionRegistry = SessionManager
