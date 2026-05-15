"""
network/client.py
=================
CryptoVault client — connects to server, performs full handshake,
sends/receives encrypted messages interactively.
"""

import os
import socket

from network.protocol import (
    frame_message, unframe_message, MsgType,
    make_hello, make_client_cert, make_key_exchange, make_data, make_bye,
    deserialize_kyber_public_key,
)
from core.certificate_authority import get_ca, Certificate
from core.key_manager import get_key_manager, ROTATION_THRESHOLD
from algorithms.kyber import kyber_encapsulate
from algorithms.rc5 import rc5_encrypt_cbc, rc5_decrypt_cbc
from algorithms.xtea import xtea_encrypt_cbc, xtea_decrypt_cbc
from algorithms.elgamal import generate_elgamal_keys
from monitor.event_bus import get_event_bus


class CryptoVaultClient:
    """
    Client for CryptoVault banking system.
    Performs full TLS-style handshake then encrypted messaging.
    """

    def __init__(self, client_name: str = 'client_user', supported_algos=None):
        self.client_name = client_name
        self.supported_algos = supported_algos
        self.session_id = None
        self.session_key = None
        self.algorithm = None
        self.msg_count = 0
        self._sock = None
        self.client_cert = None
        self.client_priv = None

    def connect(self, host: str = 'localhost', port: int = 9443):
        """Connect to server and perform the full handshake."""
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.connect((host, port))
        self.session_id = get_key_manager().generate_session_id()
        print(f"[Client] Connected to {host}:{port} | Session {self.session_id}")
        self._handshake()

    def _handshake(self):
        """
        Client-side handshake:
        1. Send HELLO
        2. Receive SERVER_CERT, verify against CA
        3. Send CLIENT_CERT (after getting one issued)
        4. Receive Kyber public key
        5. Encapsulate -> send Kyber ciphertext
        6. Receive READY, note negotiated algorithm
        """
        ca = get_ca()
        if not ca.ca_public_key or not ca.ca_private_key:
            if not ca.load_keys():
                raise ValueError('CA keys not loaded. Start the server first.')

        algos = getattr(self, 'supported_algos', None) or ['RC5', 'XTEA']
        self._send(make_hello(self.session_id, algos, self.client_name))
        print('[Client] HELLO sent')
        get_event_bus().emit('HANDSHAKE_STEP', 'Protocol',
            session_id=self.session_id, step='HELLO_SENT')

        msg = self._recv()
        if msg.get('type') != MsgType.SERVER_CERT:
            raise ValueError(f"Expected SERVER_CERT, got {msg.get('type')}")
        server_cert = Certificate.from_dict(msg['payload']['certificate'])
        if not ca.verify_certificate(server_cert):
            raise ValueError('Server certificate invalid')
        print(f"[Client] Server cert verified: subject={server_cert.subject}")
        get_event_bus().emit('HANDSHAKE_STEP', 'Protocol',
            session_id=self.session_id, step='SERVER_CERT_VERIFIED',
            subject=server_cert.subject, serial=server_cert.serial)

        if self.client_cert is None:
            self._get_own_certificate(ca)
        self._send(make_client_cert(self.session_id, self.client_cert.to_dict()))
        print(f"[Client] CLIENT_CERT sent: serial={self.client_cert.serial}")
        get_event_bus().emit('HANDSHAKE_STEP', 'Protocol',
            session_id=self.session_id, step='CLIENT_CERT_SENT')

        msg = self._recv()
        if msg.get('type') != MsgType.KEY_EXCHANGE:
            raise ValueError(f"Expected KEY_EXCHANGE, got {msg.get('type')}")
        kyber_pub = deserialize_kyber_public_key(msg['payload']['kyber_public_key'])
        get_event_bus().emit('HANDSHAKE_STEP', 'Protocol',
            session_id=self.session_id, step='KYBER_PUBKEY_RECEIVED')

        ciphertext, shared_secret = kyber_encapsulate(kyber_pub)
        self._send(make_key_exchange(
            self.session_id,
            kyber_ciphertext_hex=ciphertext.hex(),
        ))
        print(f"[Client] Kyber ciphertext sent ({len(ciphertext)} bytes)")
        get_event_bus().emit('HANDSHAKE_STEP', 'Protocol',
            session_id=self.session_id, step='KYBER_CIPHERTEXT_SENT',
            ciphertext_len=len(ciphertext),
            shared_secret_hex=shared_secret.hex())

        km = get_key_manager()
        self.session_key = km.derive_session_key(
            shared_secret, f"session-{self.session_id}")

        msg = self._recv()
        if msg.get('type') != MsgType.READY:
            raise ValueError(f"Expected READY, got {msg.get('type')}")
        self.algorithm = msg['payload']['algorithm']
        print(f"[Client] Handshake complete! Algorithm: {self.algorithm}")
        get_event_bus().emit('HANDSHAKE_STEP', 'Protocol',
            session_id=self.session_id, step='HANDSHAKE_COMPLETE',
            key_hex=self.session_key.hex())

    def _get_own_certificate(self, ca):
        """Generate own ElGamal key pair and get certificate from CA."""
        key_bits = 512
        bits_env = os.getenv('CRYPTOVAULT_KEY_BITS')
        if bits_env:
            try:
                key_bits = int(bits_env)
            except ValueError:
                pass

        client_pub, self.client_priv = generate_elgamal_keys(bits=key_bits)
        self.client_cert = ca.issue_certificate(self.client_name, client_pub)
        print(f"[Client] Certificate obtained: serial={self.client_cert.serial}")

    def send(self, message: str) -> str:
        """Encrypt and send a message. Returns decrypted server response."""
        encrypt_fn = rc5_encrypt_cbc if self.algorithm == 'RC5' else xtea_encrypt_cbc
        decrypt_fn = rc5_decrypt_cbc if self.algorithm == 'RC5' else xtea_decrypt_cbc

        self.msg_count += 1
        if self.msg_count % ROTATION_THRESHOLD == 0:
            self.session_key = get_key_manager().derive_session_key(
                self.session_key, f"rotation-{self.msg_count}")
            print(f"[Client] Key rotated at message {self.msg_count}")

        ciphertext = encrypt_fn(message.encode('utf-8'), self.session_key)
        self._send(make_data(
            self.session_id,
            ciphertext_hex=ciphertext.hex(),
            iv_hex=ciphertext[:8].hex(),
            msg_number=self.msg_count,
            algorithm=self.algorithm,
        ))

        resp_msg = self._recv()
        if resp_msg.get('type') == MsgType.DATA:
            resp_ct = bytes.fromhex(resp_msg['payload']['ciphertext_hex'])
            return decrypt_fn(resp_ct, self.session_key).decode('utf-8')
        return ''

    def disconnect(self):
        if self._sock:
            try:
                self._send(make_bye(self.session_id))
            except Exception:
                pass
            self._sock.close()

    def _send(self, msg_dict: dict):
        self._sock.sendall(frame_message(msg_dict))

    def _recv(self) -> dict:
        return unframe_message(self._sock)


def run_client(host: str = 'localhost', port: int = 9443, client_name: str = 'client_user'):
    client = CryptoVaultClient(client_name=client_name)
    client.connect(host=host, port=port)
    try:
        while True:
            text = input('> ')
            if text.strip().lower() in {'quit', 'exit', 'bye'}:
                break
            resp = client.send(text)
            print(resp)
    finally:
        client.disconnect()
