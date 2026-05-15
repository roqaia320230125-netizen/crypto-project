"""
network/server.py
=================
CryptoVault Bank Server — TCP server on port 9443.
Handles multiple simultaneous clients.
Each client connection runs a full TLS-style handshake, then encrypted messaging.
"""

import os
import socket
import threading
import time

from network.protocol import (
    frame_message, unframe_message, MsgType,
    make_server_cert, make_key_exchange, make_ready,
    make_data, make_bye, make_error,
    serialize_kyber_public_key,
)
from core.certificate_authority import get_ca, Certificate
from core.key_manager import get_key_manager, ROTATION_THRESHOLD
from core.session import SessionManager
from algorithms.kyber import kyber_keygen, kyber_decapsulate
from algorithms.rc5 import rc5_encrypt_cbc, rc5_decrypt_cbc
from algorithms.xtea import xtea_encrypt_cbc, xtea_decrypt_cbc
from monitor.event_bus import get_event_bus

HOST = '0.0.0.0'
PORT = 9443


class ClientHandler(threading.Thread):
    """
    Handles one client connection in its own thread.
    Runs: handshake -> encrypted message loop -> teardown.
    """

    def __init__(self, sock: socket.socket, addr: tuple,
                 server_cert, session_manager: SessionManager):
        super().__init__(daemon=True)
        self.sock = sock
        self.addr = addr
        self.server_cert = server_cert
        self.session_manager = session_manager
        self.session_id = None
        self.state = None

    def run(self):
        print(f"[Server] New connection from {self.addr}")
        try:
            self._handshake()
            if self.state and self.state.handshake_complete:
                self._message_loop()
        except ConnectionError as exc:
            print(f"[Server] Connection closed: {exc}")
        except Exception as exc:
            print(f"[Server] Error: {exc}")
            if self.session_id:
                self._send(make_error(self.session_id, str(exc)))
        finally:
            try:
                self.sock.close()
            except Exception:
                pass
            if self.session_id:
                self.session_manager.end_session(self.session_id)

    def _handshake(self):
        """
        Full handshake sequence:
        1. Receive HELLO from client
        2. Send SERVER_CERT
        3. Receive CLIENT_CERT, verify it
        4. Send Kyber public key (KEY_EXCHANGE step 1)
        5. Receive Kyber ciphertext (KEY_EXCHANGE step 2)
        6. Decapsulate -> derive session key
        7. Send READY
        """
        msg = self._recv()
        if msg.get('type') != MsgType.HELLO:
            raise ValueError(f"Expected HELLO, got {msg.get('type')}")

        self.session_id = msg.get('session_id') or get_key_manager().generate_session_id()
        self.state = self.session_manager.create_session(
            self.session_id, f"{self.addr[0]}:{self.addr[1]}"
        )

        client_name = msg['payload'].get('client_name')
        supported = msg['payload'].get('supported_symmetric', [])
        self.session_manager.record_handshake_step(
            self.session_id, 'HELLO_RECEIVED',
            {'client_name': client_name, 'supported_algos': supported}
        )

        self._send(make_server_cert(self.session_id, self.server_cert.to_dict()))
        self.session_manager.record_handshake_step(
            self.session_id, 'SERVER_CERT_SENT',
            {'serial': self.server_cert.serial}
        )

        msg = self._recv()
        if msg.get('type') != MsgType.CLIENT_CERT:
            raise ValueError(f"Expected CLIENT_CERT, got {msg.get('type')}")

        client_cert = Certificate.from_dict(msg['payload']['certificate'])
        ca = get_ca()
        if not ca.verify_certificate(client_cert):
            self._send(make_error(self.session_id, 'Client certificate invalid'))
            raise ValueError('Client cert verification failed')

        self.state.client_cert = client_cert
        self.session_manager.record_handshake_step(
            self.session_id, 'CLIENT_CERT_VERIFIED',
            {'subject': client_cert.subject, 'serial': client_cert.serial}
        )

        kyber_pub, kyber_priv = kyber_keygen()
        self.state.kyber_public_key = kyber_pub
        self.state.kyber_private_key = kyber_priv
        self._send(make_key_exchange(
            self.session_id,
            kyber_pubkey_dict=serialize_kyber_public_key(kyber_pub),
        ))
        self.session_manager.record_handshake_step(self.session_id, 'KYBER_PUBKEY_SENT', {})

        msg = self._recv()
        if msg.get('type') != MsgType.KEY_EXCHANGE:
            raise ValueError(f"Expected KEY_EXCHANGE, got {msg.get('type')}")

        ct_hex = msg['payload'].get('kyber_ciphertext_hex')
        if not ct_hex:
            raise ValueError('Missing Kyber ciphertext')
        ciphertext = bytes.fromhex(ct_hex)
        self.session_manager.record_handshake_step(
            self.session_id, 'KYBER_CIPHERTEXT_RECEIVED',
            {'ciphertext_len': len(ciphertext)}
        )

        shared_secret = kyber_decapsulate(ciphertext, kyber_priv)
        self.state.shared_secret = shared_secret
        km = get_key_manager()
        session_key = km.derive_session_key(shared_secret, f"session-{self.session_id}")
        self.state.session_key = session_key

        chosen_algo = 'RC5' if 'RC5' in supported else 'XTEA'
        self.state.algorithm = chosen_algo

        km.create_session(session_id=self.session_id, algorithm=chosen_algo, symmetric_key=session_key)

        self.session_manager.record_handshake_step(
            self.session_id, 'SESSION_KEY_DERIVED',
            {'key_hex': session_key.hex()}
        )

        self._send(make_ready(self.session_id, chosen_algo))
        self.session_manager.complete_handshake(self.session_id)
        print(f"[Server] Handshake complete for {self.session_id} | Algo={chosen_algo}")

    def _message_loop(self):
        """
        Receive encrypted messages, decrypt them, re-encrypt response, send back.
        Deterministic key rotation occurs every 100 messages based on msg_number.
        """
        km = get_key_manager()

        while True:
            msg = self._recv()
            if msg.get('type') == MsgType.BYE:
                break
            if msg.get('type') != MsgType.DATA:
                continue

            payload = msg.get('payload', {})
            ct_hex = payload.get('ciphertext_hex')
            msg_number = int(payload.get('msg_number', 0))
            if not ct_hex:
                continue

            session_rec = km.get_session(self.session_id)
            if not session_rec:
                break

            if msg_number and msg_number % ROTATION_THRESHOLD == 0:
                old_key = session_rec.symmetric_key
                new_key = km.derive_session_key(old_key, f"rotation-{msg_number}")
                session_rec.symmetric_key = new_key
                session_rec.rotation_count += 1
                session_rec.message_count = 0
                self.state.session_key = new_key
                get_event_bus().emit('KEY_ROTATE', session_rec.algorithm,
                    session_id=self.session_id,
                    old_key_preview=old_key.hex()[:8] + '...',
                    new_key_hex=new_key.hex(),
                    rotation_number=session_rec.rotation_count
                )

            decrypt_fn = rc5_decrypt_cbc if self.state.algorithm == 'RC5' else xtea_decrypt_cbc
            encrypt_fn = rc5_encrypt_cbc if self.state.algorithm == 'RC5' else xtea_encrypt_cbc

            ciphertext = bytes.fromhex(ct_hex)
            plaintext = decrypt_fn(ciphertext, session_rec.symmetric_key)
            self.state.messages_received += 1
            session_rec.message_count += 1

            print(f"[Server] Decrypted: {plaintext.decode('utf-8', errors='replace')}")

            response_text = f"[Bank Echo] {plaintext.decode('utf-8', errors='replace')}"
            resp_ciphertext = encrypt_fn(response_text.encode('utf-8'), session_rec.symmetric_key)
            self._send(make_data(
                self.session_id,
                ciphertext_hex=resp_ciphertext.hex(),
                iv_hex=resp_ciphertext[:8].hex(),
                msg_number=self.state.messages_sent,
                algorithm=self.state.algorithm,
            ))
            self.state.messages_sent += 1

        self._send(make_bye(self.session_id))

    def _send(self, msg_dict: dict):
        self.sock.sendall(frame_message(msg_dict))

    def _recv(self) -> dict:
        return unframe_message(self.sock)


class CryptoVaultServer:
    """Main server class. Accepts connections and spawns ClientHandler threads."""

    def __init__(self, host: str = HOST, port: int = PORT):
        self.host = host
        self.port = port
        self.session_manager = SessionManager()
        self.server_cert = None
        self._running = False
        self._sock = None
        self.server_pub = None
        self.server_priv = None

    def initialize(self):
        """
        One-time setup: initialize CA, generate server key pair,
        issue server certificate.
        """
        ca = get_ca()
        if not getattr(ca, '_initialized', False):
            ca.initialize()

        from algorithms.elgamal import generate_elgamal_keys
        key_bits = 512
        bits_env = os.getenv('CRYPTOVAULT_KEY_BITS')
        if bits_env:
            try:
                key_bits = int(bits_env)
            except ValueError:
                pass

        print(f"[Server] Generating server ElGamal key pair ({key_bits}-bit)...")
        self.server_pub, self.server_priv = generate_elgamal_keys(bits=key_bits)

        print('[Server] Requesting certificate from CA...')
        self.server_cert = ca.issue_certificate('bank_server', self.server_pub)
        print(f"[Server] Certificate issued: serial={self.server_cert.serial}")

    def start(self):
        """Start listening for connections."""
        if self.server_cert is None:
            raise RuntimeError('Call initialize() first')
        self._running = True
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(10)
        print(f"[Server] Listening on {self.host}:{self.port}")

        while self._running:
            try:
                client_sock, addr = self._sock.accept()
                handler = ClientHandler(
                    sock=client_sock,
                    addr=addr,
                    server_cert=self.server_cert,
                    session_manager=self.session_manager,
                )
                handler.start()
            except OSError:
                break

    def stop(self):
        self._running = False
        if self._sock:
            self._sock.close()


def run_server(host: str = HOST, port: int = PORT):
    server = CryptoVaultServer(host=host, port=port)
    server.initialize()
    server.start()
