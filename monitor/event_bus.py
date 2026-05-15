"""
monitor/event_bus.py
====================
Thread-safe singleton event bus. Every crypto operation emits events here.
The Flask dashboard subscribes via the get_event_bus() singleton.
"""

import queue
import threading
import time
from dataclasses import dataclass
from typing import Optional, Callable, List, Dict, Any

__all__ = [
    'CryptoEvent',
    'EVENT_TYPES',
    'EventBus',
    'get_event_bus',
    'emit',
]


@dataclass
class CryptoEvent:
    """Structured event emitted by any cryptographic operation."""
    type: str
    algorithm: str
    timestamp: float
    session_id: Optional[str]
    data: Dict[str, Any]


EVENT_TYPES = {
    'KEY_GEN',
    'KEY_SCHEDULE',
    'ENCRYPT',
    'DECRYPT',
    'SIGN',
    'VERIFY',
    'ENCAPSULATE',
    'DECAPSULATE',
    'CERT_ISSUED',
    'CERT_VERIFIED',
    'CERT_REVOKED',
    'HANDSHAKE_STEP',
    'SESSION_START',
    'SESSION_END',
    'KEY_ROTATE',
    'FILE_ENCRYPT',
    'FILE_DECRYPT',
    'PERF_SAMPLE',
    'ERROR',
}


class EventBus:
    """Thread-safe event bus with subscriber callbacks and history."""

    def __init__(self, max_history: int = 500):
        self._queue = queue.Queue()
        self._subscribers: List[Callable[[CryptoEvent], None]] = []
        self._lock = threading.RLock()
        self._history: List[CryptoEvent] = []
        self._max_history = max_history
        self._running = False
        self._dispatch_thread = None

    def start(self):
        """Start the background dispatch thread."""
        if self._running:
            return
        self._running = True
        self._dispatch_thread = threading.Thread(
            target=self._dispatch_loop,
            daemon=True,
            name='EventBus-Dispatcher',
        )
        self._dispatch_thread.start()

    def stop(self):
        """Stop the dispatch thread."""
        self._running = False
        self._queue.put(None)

    def emit(self, event_type: Any, algorithm: str = None,
             session_id: Optional[str] = None, **data):
        """
        Emit a crypto event. Accepts either:
          - emit('ENCRYPT', 'RC5', session_id='...', key_hex='...')
          - emit(event_dict)
          - emit(CryptoEvent(...))
        """
        event = self._coerce_event(event_type, algorithm, session_id, data)
        self._queue.put(event)

    def subscribe(self, callback: Callable[[CryptoEvent], None]):
        """Register a callback. Called for every new event."""
        with self._lock:
            self._subscribers.append(callback)

    def get_history(self, limit: int = 100, event_type: str = None) -> List[CryptoEvent]:
        """Return recent events, optionally filtered by type."""
        with self._lock:
            events = self._history[-limit:]
            if event_type:
                events = [e for e in events if e.type == event_type]
            return list(events)

    def get_stats(self) -> dict:
        """Return counts per event type for the dashboard."""
        with self._lock:
            stats: Dict[str, int] = {}
            for event in self._history:
                stats[event.type] = stats.get(event.type, 0) + 1
            return stats

    def _dispatch_loop(self):
        """Background thread: dequeue events, call subscribers, add to history."""
        while self._running:
            try:
                event = self._queue.get(timeout=0.1)
                if event is None:
                    break
                with self._lock:
                    self._history.append(event)
                    if len(self._history) > self._max_history:
                        self._history.pop(0)
                    subscribers = list(self._subscribers)
                for callback in subscribers:
                    try:
                        callback(event)
                    except Exception:
                        pass
            except queue.Empty:
                continue

    def _coerce_event(self, event_type: Any, algorithm: Optional[str],
                      session_id: Optional[str], data: Dict[str, Any]) -> CryptoEvent:
        if isinstance(event_type, CryptoEvent):
            return event_type
        if isinstance(event_type, dict):
            event_dict = event_type
            event_data = event_dict.get('data')
            if event_data is None:
                event_data = {k: v for k, v in event_dict.items()
                              if k not in {'type', 'algorithm', 'timestamp', 'session_id'}}
            return CryptoEvent(
                type=event_dict.get('type', 'ERROR'),
                algorithm=event_dict.get('algorithm', 'UNKNOWN'),
                timestamp=event_dict.get('timestamp', time.time()),
                session_id=event_dict.get('session_id'),
                data=event_data,
            )
        return CryptoEvent(
            type=str(event_type),
            algorithm=algorithm or 'UNKNOWN',
            timestamp=time.time(),
            session_id=session_id,
            data=data,
        )


_event_bus_instance: Optional[EventBus] = None
_singleton_lock = threading.Lock()


def get_event_bus() -> EventBus:
    """Get or create the singleton EventBus. Thread-safe."""
    global _event_bus_instance
    if _event_bus_instance is None:
        with _singleton_lock:
            if _event_bus_instance is None:
                _event_bus_instance = EventBus()
                _event_bus_instance.start()
    return _event_bus_instance


def emit(event_type: Any, algorithm: str = None, **kwargs):
    """Module-level shortcut for emitting events."""
    get_event_bus().emit(event_type, algorithm, **kwargs)
