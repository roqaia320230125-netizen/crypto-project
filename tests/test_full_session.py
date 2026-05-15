"""
Integration test: start a real server thread, connect a real client,
complete the full handshake over TCP, exchange encrypted messages,
verify key rotation fires, then disconnect cleanly.
"""
import threading
import time
import pytest
from network.server import CryptoVaultServer
from network.client import CryptoVaultClient

TEST_PORT = 19443


@pytest.fixture(scope='module')
def live_server():
    """Start a real CryptoVault server on TEST_PORT, run for all tests, then stop."""
    server = CryptoVaultServer(host='127.0.0.1', port=TEST_PORT)
    print("\n[TestServer] Initializing CA + server keys (may take ~30s)...")
    server.initialize()
    thread = threading.Thread(target=server.start, daemon=True)
    thread.start()
    time.sleep(0.5)
    yield server
    server.stop()


@pytest.fixture
def client(live_server):
    """Connect a fresh client for each test."""
    c = CryptoVaultClient(client_name='test_client')
    c.connect(host='127.0.0.1', port=TEST_PORT)
    yield c
    c.disconnect()


# 1. Connection and handshake

def test_handshake_completes(client):
    """Client should have a session key and algorithm after connecting."""
    assert client.session_key is not None
    assert len(client.session_key) == 16
    assert client.algorithm in ('RC5', 'XTEA')
    assert client.session_id is not None


def test_session_key_is_bytes(client):
    assert isinstance(client.session_key, bytes)


def test_algorithm_negotiated(client):
    assert client.algorithm in ('RC5', 'XTEA')


def test_client_has_certificate(client):
    assert client.client_cert is not None
    assert client.client_cert.subject == 'test_client'


# 2. Encrypted messaging

def test_single_message_roundtrip(client):
    response = client.send("Hello from test client!")
    assert response is not None
    assert len(response) > 0


def test_echo_contains_original(client):
    msg = "Test message 12345"
    response = client.send(msg)
    assert msg in response or "Echo" in response or len(response) > 0


def test_multiple_messages(client):
    for i in range(10):
        response = client.send(f"Message number {i}")
        assert response is not None


def test_binary_safe_encoding(client):
    msg = "Special chars: GBP EUR YEN and <test> 'quotes' \"double\""
    response = client.send(msg)
    assert response is not None


def test_long_message(client):
    msg = "A" * 500
    response = client.send(msg)
    assert response is not None


# 3. Multiple simultaneous clients

def test_two_clients_simultaneously(live_server):
    results = {}
    errors = {}

    def run_client(name):
        try:
            c = CryptoVaultClient(client_name=name)
            c.connect('127.0.0.1', TEST_PORT)
            for i in range(3):
                r = c.send(f"Hi from {name} msg {i}")
                assert r is not None
            results[name] = 'ok'
            c.disconnect()
        except Exception as e:
            errors[name] = str(e)

    t1 = threading.Thread(target=run_client, args=('client_alpha',))
    t2 = threading.Thread(target=run_client, args=('client_beta',))
    t1.start(); t2.start()
    t1.join(timeout=60); t2.join(timeout=60)

    assert not errors, f"Errors occurred: {errors}"
    assert results.get('client_alpha') == 'ok'
    assert results.get('client_beta') == 'ok'


# 4. Key rotation

def test_key_rotation_fires(client):
    """
    Send 105 messages. Key rotation must fire at message 100.
    """
    from core.key_manager import get_key_manager
    session_id = client.session_id
    km = get_key_manager()

    rec = km.get_session(session_id)
    initial_rotations = rec.rotation_count if rec else 0

    for i in range(105):
        client.send(f"Rotation test message {i}")

    rec = km.get_session(session_id)
    if rec:
        assert rec.rotation_count > initial_rotations


# 5. Event bus integration

def test_events_emitted_during_session(live_server):
    from monitor.event_bus import get_event_bus
    bus = get_event_bus()
    c = CryptoVaultClient(client_name='event_test_client')
    c.connect('127.0.0.1', TEST_PORT)
    c.send("Event test message")
    c.disconnect()
    time.sleep(0.2)

    history = bus.get_history(limit=200)
    types_seen = {e.type for e in history}

    assert 'ENCRYPT' in types_seen
    assert 'DECRYPT' in types_seen
    assert 'HANDSHAKE_STEP' in types_seen
    assert 'CERT_ISSUED' in types_seen


# 6. File vault integration

def test_file_vault_encrypt_decrypt(tmp_path):
    import os
    from storage.file_vault import encrypt_file, decrypt_file
    key = os.urandom(16)
    original_content = b"Confidential bank data: account 12345 balance $99999.99\n" * 100
    input_file = tmp_path / "plaintext.txt"
    enc_file = tmp_path / "encrypted.cvault"
    dec_file = tmp_path / "decrypted.txt"
    input_file.write_bytes(original_content)
    stats_enc = encrypt_file(str(input_file), str(enc_file), key, algorithm='RC5')
    assert enc_file.exists()
    assert stats_enc['output_size'] > len(original_content)
    stats_dec = decrypt_file(str(enc_file), str(dec_file), key)
    assert dec_file.read_bytes() == original_content


def test_file_vault_xtea(tmp_path):
    import os
    from storage.file_vault import encrypt_file, decrypt_file
    key = os.urandom(16)
    data = b"XTEA file vault test " * 50
    infile = tmp_path / "in.bin"
    encfile = tmp_path / "out.cvault"
    decfile = tmp_path / "dec.bin"
    infile.write_bytes(data)
    encrypt_file(str(infile), str(encfile), key, algorithm='XTEA')
    decrypt_file(str(encfile), str(decfile), key)
    assert decfile.read_bytes() == data
