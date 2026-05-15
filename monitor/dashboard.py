"""
monitor/dashboard.py
====================
Flask + Flask-SocketIO server that streams all CryptoVault events
to the browser dashboard in real time.

Run standalone:  python -m monitor.dashboard
Or import and call start_dashboard(port=5000) from demo/run_server.py
"""

import threading
import time
from flask import Flask, render_template, jsonify
from flask_socketio import SocketIO, emit
from monitor.event_bus import get_event_bus, CryptoEvent

# ─── App Setup ────────────────────────────────────────────────────────────────

app = Flask(__name__, template_folder='templates')
app.config['SECRET_KEY'] = 'cryptovault-monitor-2024'
socketio = SocketIO(app, cors_allowed_origins='*', async_mode='threading')

# ─── Event → SocketIO Bridge ──────────────────────────────────────────────────


def _event_to_dict(event: CryptoEvent) -> dict:
    """Convert a CryptoEvent dataclass to a JSON-serializable dict."""
    return {
        'type': event.type,
        'algorithm': event.algorithm,
        'timestamp': event.timestamp,
        'session_id': event.session_id,
        'data': event.data,
    }


def _register_bus_subscriber():
    """
    Subscribe to the EventBus and forward every event to all
    connected WebSocket clients under the appropriate Socket.IO channel.
    """
    key_events = {'KEY_GEN', 'KEY_ROTATE', 'KEY_SCHEDULE'}
    cert_events = {'CERT_ISSUED', 'CERT_VERIFIED', 'CERT_REVOKED'}
    hs_events = {'HANDSHAKE_STEP', 'SESSION_START', 'SESSION_END'}
    crypto_ops = {
        'ENCRYPT', 'DECRYPT', 'SIGN', 'VERIFY',
        'ENCAPSULATE', 'DECAPSULATE', 'FILE_ENCRYPT', 'FILE_DECRYPT',
    }

    def on_event(event: CryptoEvent):
        d = _event_to_dict(event)
        socketio.emit('any_event', d)
        if event.type in key_events:
            socketio.emit('key_event', d)
        elif event.type in cert_events:
            socketio.emit('cert_event', d)
        elif event.type in hs_events:
            socketio.emit('handshake_step', d)
        elif event.type in crypto_ops:
            socketio.emit('crypto_event', d)
        elif event.type == 'PERF_SAMPLE':
            socketio.emit('perf_update', d)
        elif event.type == 'ERROR':
            socketio.emit('error_event', d)

    get_event_bus().subscribe(on_event)


# ─── HTTP Routes ──────────────────────────────────────────────────────────────


@app.route('/')
@app.route('/monitor')
def monitor():
    """Serve the dashboard HTML."""
    return render_template('dashboard.html')


@app.route('/api/history')
def api_history():
    """REST endpoint: last 200 events for initial page load."""
    history = get_event_bus().get_history(limit=200)
    return jsonify([_event_to_dict(e) for e in history])


@app.route('/api/stats')
def api_stats():
    """REST endpoint: event type counts."""
    return jsonify(get_event_bus().get_stats())


@app.route('/api/sessions')
def api_sessions():
    """REST endpoint: all active sessions."""
    from core.key_manager import get_key_manager
    return jsonify(get_key_manager().get_all_sessions())


@app.route('/api/certs')
def api_certs():
    """REST endpoint: CA certificate summary."""
    from core.certificate_authority import get_ca
    ca = get_ca()
    if not ca._initialized:
        return jsonify([])
    return jsonify(ca.get_issued_certs_summary())


# ─── WebSocket Events ─────────────────────────────────────────────────────────


@socketio.on('connect')
def on_connect():
    """Client connected — send snapshot of current state."""
    from core.key_manager import get_key_manager

    key_events = {'KEY_GEN', 'KEY_ROTATE', 'KEY_SCHEDULE'}
    cert_events = {'CERT_ISSUED', 'CERT_VERIFIED', 'CERT_REVOKED'}
    hs_events = {'HANDSHAKE_STEP', 'SESSION_START', 'SESSION_END'}
    crypto_ops = {
        'ENCRYPT', 'DECRYPT', 'SIGN', 'VERIFY',
        'ENCAPSULATE', 'DECAPSULATE', 'FILE_ENCRYPT', 'FILE_DECRYPT',
    }

    history = get_event_bus().get_history(limit=500)
    for event in history:
        d = _event_to_dict(event)
        emit('any_event', d)
        if event.type in key_events:
            emit('key_event', d)
        elif event.type in cert_events:
            emit('cert_event', d)
        elif event.type in hs_events:
            emit('handshake_step', d)
        elif event.type in crypto_ops:
            emit('crypto_event', d)
        elif event.type == 'PERF_SAMPLE':
            emit('perf_update', d)
        elif event.type == 'ERROR':
            emit('error_event', d)

    sessions = get_key_manager().get_all_sessions()
    emit('session_update', {'sessions': sessions})


@socketio.on('request_sessions')
def on_request_sessions():
    from core.key_manager import get_key_manager
    sessions = get_key_manager().get_all_sessions()
    emit('session_update', {'sessions': sessions})


@socketio.on('request_certs')
def on_request_certs():
    from core.certificate_authority import get_ca
    ca = get_ca()
    certs = ca.get_issued_certs_summary() if ca._initialized else []
    emit('cert_list', {'certs': certs})


# ─── Periodic Session Pusher ──────────────────────────────────────────────────


def _session_push_loop():
    """Push session state to all clients every 2 seconds."""
    from core.key_manager import get_key_manager
    while True:
        time.sleep(2)
        try:
            sessions = get_key_manager().get_all_sessions()
            socketio.emit('session_update', {'sessions': sessions})
        except Exception:
            pass


# ─── Public API ───────────────────────────────────────────────────────────────

_dashboard_started = False
_dashboard_lock = threading.Lock()


def start_dashboard(port: int = 5000, open_browser: bool = False):
    """
    Start the dashboard server in a background thread.
    Safe to call multiple times — only starts once.
    """
    global _dashboard_started
    with _dashboard_lock:
        if _dashboard_started:
            return
        _dashboard_started = True

    _register_bus_subscriber()

    t = threading.Thread(target=_session_push_loop, daemon=True)
    t.start()

    def run_flask():
        print(f"[Monitor] Dashboard running at http://localhost:{port}")
        socketio.run(app, host='0.0.0.0', port=port, allow_unsafe_werkzeug=True)

    flask_thread = threading.Thread(target=run_flask, daemon=True, name='DashboardFlask')
    flask_thread.start()

    if open_browser:
        import webbrowser
        import time as _t
        _t.sleep(1.5)
        webbrowser.open(f'http://localhost:{port}')


if __name__ == '__main__':
    start_dashboard(port=5000, open_browser=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print('\n[Monitor] Shutting down.')
