"""
core/certificate_authority.py
==============================
Simulates a Certificate Authority (CA) for the CryptoVault system.
Issues ElGamal-signed certificates and verifies them during handshake.
"""

import json
import os
import time
import threading
from dataclasses import dataclass
from typing import Optional, Dict

from algorithms.elgamal import generate_elgamal_keys, elgamal_sign, elgamal_verify
from monitor.event_bus import get_event_bus

__all__ = ['Certificate', 'CertificateAuthority', 'get_ca']

DEFAULT_CA_KEY_PATH = os.path.join(os.path.dirname(__file__), 'ca_keys.json')


@dataclass
class Certificate:
    """
    A CryptoVault digital certificate (simplified X.509 analogue).
    Signed by the CA's ElGamal private key.
    """
    serial: int
    subject: str
    subject_public_key: tuple
    issuer: str
    not_before: float
    not_after: float
    signature: Optional[tuple]

    def get_signable_bytes(self) -> bytes:
        """Return the canonical byte representation of fields to be signed."""
        p, g, y = self.subject_public_key
        fields = (
            f"serial={self.serial}|"
            f"subject={self.subject}|"
            f"issuer={self.issuer}|"
            f"not_before={self.not_before:.0f}|"
            f"not_after={self.not_after:.0f}|"
            f"pk_p={p}|pk_g={g}|pk_y={y}"
        )
        return fields.encode('utf-8')

    def is_expired(self) -> bool:
        return time.time() > self.not_after

    def to_dict(self) -> dict:
        """JSON-serializable form for network transmission."""
        p, g, y = self.subject_public_key
        r, s = self.signature if self.signature else (0, 0)
        return {
            'serial': self.serial,
            'subject': self.subject,
            'issuer': self.issuer,
            'not_before': self.not_before,
            'not_after': self.not_after,
            'public_key': {'p': str(p), 'g': str(g), 'y': str(y)},
            'signature': {'r': str(r), 's': str(s)},
        }

    @staticmethod
    def from_dict(d: dict) -> 'Certificate':
        """Deserialize from dict (for network transmission)."""
        pk = d['public_key']
        sig = d['signature']
        return Certificate(
            serial=d['serial'],
            subject=d['subject'],
            subject_public_key=(int(pk['p']), int(pk['g']), int(pk['y'])),
            issuer=d['issuer'],
            not_before=d['not_before'],
            not_after=d['not_after'],
            signature=(int(sig['r']), int(sig['s'])),
        )


class CertificateAuthority:
    """CryptoVault Certificate Authority."""

    CA_NAME = 'CryptoVault-CA'
    CERT_VALIDITY_DAYS = 365

    def __init__(self, key_bits: int = 512):
        self._lock = threading.RLock()
        self._serial_counter = 1
        self._issued: Dict[int, Certificate] = {}
        self._revoked: set = set()
        self.ca_public_key = None
        self.ca_private_key = None
        self._initialized = False
        self._key_bits = key_bits

    def initialize(self):
        """Generate the CA's own key pair."""
        bits_env = os.getenv('CRYPTOVAULT_KEY_BITS')
        if bits_env:
            try:
                self._key_bits = int(bits_env)
            except ValueError:
                pass

        print(f"[CA] Generating {self._key_bits}-bit ElGamal key pair for CA...")
        t0 = time.perf_counter()
        self.ca_public_key, self.ca_private_key = generate_elgamal_keys(bits=self._key_bits)
        elapsed = time.perf_counter() - t0
        print(f"[CA] Key generation complete in {elapsed:.2f}s")
        self._initialized = True
        try:
            self.save_keys()
        except Exception:
            pass
        get_event_bus().emit('KEY_GEN', 'ElGamal-CA',
            bits=self._key_bits,
            time_ms=elapsed * 1000,
            purpose='certificate_authority_root_key'
        )

    def save_keys(self, path: str = None) -> bool:
        """Persist CA public/private keys to disk for multi-process demos."""
        if not self.ca_public_key or not self.ca_private_key:
            return False
        path = path or DEFAULT_CA_KEY_PATH
        p, g, y = self.ca_public_key
        p2, g2, x = self.ca_private_key
        data = {
            'public': {'p': str(p), 'g': str(g), 'y': str(y)},
            'private': {'p': str(p2), 'g': str(g2), 'x': str(x)},
            'key_bits': self._key_bits,
            'created_at': time.time(),
        }
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(data, f)
        return True

    def load_keys(self, path: str = None) -> bool:
        """Load CA keys from disk. Returns True on success."""
        if self.ca_public_key and self.ca_private_key:
            self._initialized = True
            return True
        path = path or DEFAULT_CA_KEY_PATH
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
        except FileNotFoundError:
            return False
        pub = data.get('public')
        priv = data.get('private')
        if not pub or not priv:
            return False
        self.ca_public_key = (int(pub['p']), int(pub['g']), int(pub['y']))
        self.ca_private_key = (int(priv['p']), int(priv['g']), int(priv['x']))
        self._key_bits = int(data.get('key_bits', self._key_bits))
        self._initialized = True
        return True

    def issue_certificate(self, subject: str, subject_public_key: tuple) -> Certificate:
        """Issue a signed certificate for a subject."""
        assert self._initialized, 'CA not initialized — call initialize() first'
        now = time.time()
        with self._lock:
            serial = self._serial_counter
            self._serial_counter += 1

        cert = Certificate(
            serial=serial,
            subject=subject,
            subject_public_key=subject_public_key,
            issuer=self.CA_NAME,
            not_before=now,
            not_after=now + self.CERT_VALIDITY_DAYS * 86400,
            signature=None,
        )

        signable_bytes = cert.get_signable_bytes()
        cert.signature = elgamal_sign(signable_bytes, self.ca_private_key)

        with self._lock:
            self._issued[serial] = cert

        get_event_bus().emit('CERT_ISSUED', 'CA',
            serial=serial,
            subject=subject,
            not_after=cert.not_after,
            signature_r_preview=hex(cert.signature[0])[:12] + '...'
        )
        return cert

    def verify_certificate(self, cert: Certificate) -> bool:
        """Verify signature and validity for a certificate."""
        if cert.issuer != self.CA_NAME:
            return self._fail_verify(cert, 'Wrong issuer')
        if cert.is_expired():
            return self._fail_verify(cert, 'Certificate expired')
        if cert.serial in self._revoked:
            return self._fail_verify(cert, 'Certificate revoked')
        if cert.signature is None:
            return self._fail_verify(cert, 'No signature')

        signable_bytes = cert.get_signable_bytes()
        valid = elgamal_verify(signable_bytes, cert.signature, self.ca_public_key)

        get_event_bus().emit('CERT_VERIFIED', 'CA',
            serial=cert.serial,
            subject=cert.subject,
            valid=valid
        )
        return valid

    def revoke_certificate(self, serial: int):
        with self._lock:
            self._revoked.add(serial)
        get_event_bus().emit('CERT_REVOKED', 'CA', serial=serial)

    def is_revoked(self, serial: int) -> bool:
        return serial in self._revoked

    def get_ca_public_key(self) -> tuple:
        return self.ca_public_key

    def get_issued_certs_summary(self) -> list:
        """For the monitor dashboard."""
        with self._lock:
            return [
                {
                    'serial': c.serial,
                    'subject': c.subject,
                    'not_after': c.not_after,
                    'revoked': c.serial in self._revoked,
                    'expired': c.is_expired(),
                }
                for c in self._issued.values()
            ]

    def _fail_verify(self, cert: Certificate, reason: str) -> bool:
        get_event_bus().emit('CERT_VERIFIED', 'CA',
            serial=cert.serial,
            subject=cert.subject,
            valid=False,
            reason=reason
        )
        return False


_ca_instance: Optional[CertificateAuthority] = None
_ca_lock = threading.Lock()


def get_ca() -> CertificateAuthority:
    global _ca_instance
    if _ca_instance is None:
        with _ca_lock:
            if _ca_instance is None:
                _ca_instance = CertificateAuthority()
    return _ca_instance
