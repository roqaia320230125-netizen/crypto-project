"""
network/protocol.py
===================
Defines the CryptoVault custom TLS-style protocol:
- Message types and their JSON schemas
- 4-byte length-prefixed framing for TCP transmission
- Handshake step sequence (state machine)
"""

import json
import struct
from dataclasses import dataclass
from typing import Any, Dict, Optional, List

__all__ = [
    'MsgType', 'MessageType', 'Message',
    'frame_message', 'unframe_message',
    'encode_message', 'decode_message',
    'send_message', 'recv_message',
    'make_hello', 'make_server_cert', 'make_client_cert',
    'make_key_exchange', 'make_ready', 'make_data', 'make_bye', 'make_error',
    'serialize_kyber_public_key', 'deserialize_kyber_public_key',
    'serialize_kyber_private_key', 'deserialize_kyber_private_key',
]


class MsgType:
    HELLO = 'HELLO'
    SERVER_CERT = 'SERVER_CERT'
    CLIENT_CERT = 'CLIENT_CERT'
    KEY_EXCHANGE = 'KEY_EXCHANGE'
    READY = 'READY'
    DATA = 'DATA'
    ROTATE_NOTIFY = 'ROTATE_NOTIFY'
    BYE = 'BYE'
    ERROR = 'ERROR'


MessageType = MsgType


@dataclass
class Message:
    type: str
    session_id: Optional[str]
    payload: Dict[str, Any]


# ---------------------------------------------------------------------------
# Framing
# ---------------------------------------------------------------------------

def frame_message(msg_dict: dict) -> bytes:
    """
    Serialize a message dict to bytes with a 4-byte length prefix.
    Format: [4 bytes big-endian length][JSON bytes]
    """
    json_bytes = json.dumps(msg_dict, separators=(',', ':')).encode('utf-8')
    length_prefix = struct.pack('>I', len(json_bytes))
    return length_prefix + json_bytes


def unframe_message(sock) -> dict:
    """
    Read one framed message from a socket.
    Blocks until a complete message is received.
    """
    length_bytes = _recv_exact(sock, 4)
    if not length_bytes:
        raise ConnectionError('Socket closed')
    msg_len = struct.unpack('>I', length_bytes)[0]
    if msg_len > 10 * 1024 * 1024:
        raise ValueError(f"Message too large: {msg_len} bytes")
    json_bytes = _recv_exact(sock, msg_len)
    return json.loads(json_bytes.decode('utf-8'))


def _recv_exact(sock, n: int) -> bytes:
    """Read exactly n bytes from socket, handling partial reads."""
    data = b''
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError('Socket closed during read')
        data += chunk
    return data


# ---------------------------------------------------------------------------
# Backwards-compatible helpers
# ---------------------------------------------------------------------------

def encode_message(message: Any) -> bytes:
    """Encode a Message or dict into framed bytes."""
    return frame_message(_message_to_dict(message))


def decode_message(data: bytes) -> dict:
    """Decode framed bytes into a message dict."""
    if len(data) < 4:
        raise ValueError('Framed message too short')
    msg_len = struct.unpack('>I', data[:4])[0]
    json_bytes = data[4:4 + msg_len]
    return json.loads(json_bytes.decode('utf-8'))


def send_message(sock, message: Any):
    """Send a framed message over a socket."""
    sock.sendall(encode_message(message))


def recv_message(sock) -> dict:
    """Receive a framed message from a socket."""
    return unframe_message(sock)


def _message_to_dict(message: Any) -> dict:
    if isinstance(message, Message):
        return {
            'type': message.type,
            'session_id': message.session_id,
            'payload': message.payload or {},
        }
    if isinstance(message, dict):
        return message
    raise TypeError('Message must be a Message or dict')


# ---------------------------------------------------------------------------
# Message constructors
# ---------------------------------------------------------------------------

def make_hello(session_id: str, supported_algos: list, client_name: str) -> dict:
    return {
        'type': MsgType.HELLO,
        'session_id': session_id,
        'payload': {
            'client_name': client_name,
            'supported_symmetric': supported_algos,
            'supports_kyber': True,
            'supports_elgamal': True,
        },
    }


def make_server_cert(session_id: str, cert_dict: dict) -> dict:
    return {
        'type': MsgType.SERVER_CERT,
        'session_id': session_id,
        'payload': {'certificate': cert_dict},
    }


def make_client_cert(session_id: str, cert_dict: dict) -> dict:
    return {
        'type': MsgType.CLIENT_CERT,
        'session_id': session_id,
        'payload': {'certificate': cert_dict},
    }


def make_key_exchange(session_id: str, kyber_pubkey_dict: dict = None,
                      kyber_ciphertext_hex: str = None,
                      elgamal_c1: str = None, elgamal_c2: str = None) -> dict:
    return {
        'type': MsgType.KEY_EXCHANGE,
        'session_id': session_id,
        'payload': {
            'kyber_public_key': kyber_pubkey_dict,
            'kyber_ciphertext_hex': kyber_ciphertext_hex,
            'elgamal_c1': elgamal_c1,
            'elgamal_c2': elgamal_c2,
        },
    }


def make_ready(session_id: str, chosen_algorithm: str) -> dict:
    return {
        'type': MsgType.READY,
        'session_id': session_id,
        'payload': {'algorithm': chosen_algorithm},
    }


def make_data(session_id: str, ciphertext_hex: str, iv_hex: str,
              msg_number: int, algorithm: str) -> dict:
    return {
        'type': MsgType.DATA,
        'session_id': session_id,
        'payload': {
            'ciphertext_hex': ciphertext_hex,
            'iv_hex': iv_hex,
            'msg_number': msg_number,
            'algorithm': algorithm,
        },
    }


def make_bye(session_id: str) -> dict:
    return {'type': MsgType.BYE, 'session_id': session_id, 'payload': {}}


def make_error(session_id: str, message: str) -> dict:
    return {
        'type': MsgType.ERROR,
        'session_id': session_id,
        'payload': {'message': message},
    }


# ---------------------------------------------------------------------------
# Kyber key serialization
# ---------------------------------------------------------------------------

def serialize_kyber_public_key(public_key: tuple) -> dict:
    """Convert Kyber public key to JSON-safe dict."""
    rho, b = public_key
    return {'rho_hex': rho.hex(), 'b': [list(poly) for poly in b]}


def deserialize_kyber_public_key(d: dict) -> tuple:
    rho = bytes.fromhex(d['rho_hex'])
    b = [list(poly) for poly in d['b']]
    return (rho, b)


def serialize_kyber_private_key(private_key: tuple) -> dict:
    (s,) = private_key
    return {'s': [list(poly) for poly in s]}


def deserialize_kyber_private_key(d: dict) -> tuple:
    s = [list(poly) for poly in d['s']]
    return (s,)
