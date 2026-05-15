"""
Tests for CertificateAuthority: issue, verify, revoke, expiry.
"""
import time
import pytest
from core.certificate_authority import CertificateAuthority, Certificate
from algorithms.elgamal import generate_elgamal_keys


@pytest.fixture(scope='module')
def ca():
    """Initialize one CA instance for all tests in this module."""
    authority = CertificateAuthority(key_bits=256)
    authority.initialize()
    return authority


@pytest.fixture(scope='module')
def server_keys():
    return generate_elgamal_keys(bits=256)


@pytest.fixture(scope='module')
def client_keys():
    return generate_elgamal_keys(bits=256)


# 1. Initialization

def test_ca_initialized(ca):
    assert ca._initialized is True
    assert ca.ca_public_key is not None
    assert ca.ca_private_key is not None


def test_ca_has_key_pair(ca):
    p, g, y = ca.ca_public_key
    assert isinstance(p, int)
    assert isinstance(g, int)
    assert isinstance(y, int)


# 2. Certificate issuance

def test_issue_certificate_returns_cert(ca, server_keys):
    pub, _ = server_keys
    cert = ca.issue_certificate('bank_server', pub)
    assert isinstance(cert, Certificate)


def test_cert_subject(ca, server_keys):
    pub, _ = server_keys
    cert = ca.issue_certificate('bank_server_2', pub)
    assert cert.subject == 'bank_server_2'


def test_cert_issuer(ca, server_keys):
    pub, _ = server_keys
    cert = ca.issue_certificate('test_subject', pub)
    assert cert.issuer == 'CryptoVault-CA'


def test_cert_serial_increments(ca, server_keys):
    pub, _ = server_keys
    cert_a = ca.issue_certificate('subject_a', pub)
    cert_b = ca.issue_certificate('subject_b', pub)
    assert cert_b.serial > cert_a.serial


def test_cert_has_signature(ca, server_keys):
    pub, _ = server_keys
    cert = ca.issue_certificate('signed_subject', pub)
    assert cert.signature is not None
    assert len(cert.signature) == 2


def test_cert_validity_period(ca, server_keys):
    pub, _ = server_keys
    now = time.time()
    cert = ca.issue_certificate('validity_test', pub)
    assert cert.not_before <= now + 1
    assert cert.not_after >= now + 364 * 86400


# 3. Certificate verification

def test_verify_valid_cert(ca, server_keys):
    pub, _ = server_keys
    cert = ca.issue_certificate('verify_test', pub)
    assert ca.verify_certificate(cert) is True


def test_verify_client_cert(ca, client_keys):
    pub, _ = client_keys
    cert = ca.issue_certificate('client_alice', pub)
    assert ca.verify_certificate(cert) is True


def test_verify_tampered_cert_fails(ca, server_keys):
    """Changing any field after signing must fail verification."""
    pub, _ = server_keys
    cert = ca.issue_certificate('tamper_test', pub)
    cert.subject = 'attacker'
    assert ca.verify_certificate(cert) is False


def test_verify_wrong_public_key_fails(ca):
    """Certificate verified against wrong CA public key should fail."""
    other_ca = CertificateAuthority(key_bits=256)
    other_ca.initialize()
    pub, _ = generate_elgamal_keys(bits=256)
    cert = ca.issue_certificate('cross_ca_test', pub)
    assert other_ca.verify_certificate(cert) is False


# 4. Revocation

def test_revoke_certificate(ca, server_keys):
    pub, _ = server_keys
    cert = ca.issue_certificate('revoke_me', pub)
    assert ca.verify_certificate(cert) is True
    ca.revoke_certificate(cert.serial)
    assert ca.verify_certificate(cert) is False


def test_is_revoked(ca, server_keys):
    pub, _ = server_keys
    cert = ca.issue_certificate('revoke_check', pub)
    assert ca.is_revoked(cert.serial) is False
    ca.revoke_certificate(cert.serial)
    assert ca.is_revoked(cert.serial) is True


# 5. Serialization

def test_cert_serialize_deserialize(ca, server_keys):
    pub, _ = server_keys
    cert = ca.issue_certificate('serialize_test', pub)
    d = cert.to_dict()
    cert2 = Certificate.from_dict(d)
    assert cert2.subject == cert.subject
    assert cert2.serial == cert.serial
    assert cert2.signature == cert.signature


def test_deserialized_cert_verifies(ca, server_keys):
    """Serialized then deserialized cert must still verify."""
    pub, _ = server_keys
    cert = ca.issue_certificate('roundtrip_verify', pub)
    cert2 = Certificate.from_dict(cert.to_dict())
    assert ca.verify_certificate(cert2) is True


# 6. Summary

def test_issued_certs_summary(ca, server_keys):
    pub, _ = server_keys
    before = len(ca.get_issued_certs_summary())
    ca.issue_certificate('summary_test', pub)
    after = len(ca.get_issued_certs_summary())
    assert after == before + 1
