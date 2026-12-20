"""X.509 / CSR handling and every branch of certificate verification."""

from datetime import timedelta

import pytest
from asn1crypto import pem
from cryptography import x509 as ref_x509
from cryptography.hazmat.primitives import serialization

from cipherlink.pki import certificates as pki


@pytest.fixture(scope="session")
def root(ca_key):
    return pki.create_root_certificate("Test Root CA", ca_key)


@pytest.fixture(scope="session")
def ahmad_cert(root, ca_key, rsa_key):
    return pki.issue_certificate("ahmad", rsa_key.public_key, root, ca_key, 3600)


def test_root_is_accepted_by_reference_implementation(root):
    cert = ref_x509.load_pem_x509_certificate(root.encode())
    cert.verify_directly_issued_by(cert)


def test_issued_certificate_is_accepted_by_reference_implementation(root, ahmad_cert):
    ca = ref_x509.load_pem_x509_certificate(root.encode())
    ref_x509.load_pem_x509_certificate(ahmad_cert.encode()).verify_directly_issued_by(ca)


def test_csr_is_accepted_by_reference_implementation(rsa_key):
    assert ref_x509.load_pem_x509_csr(pki.create_csr("ahmad", rsa_key).encode()).is_signature_valid


def test_private_key_pem_roundtrip_and_reference_load(rsa_key):
    text = pki.private_key_to_pem(rsa_key)
    assert pki.private_key_from_pem(text) == rsa_key
    serialization.load_pem_private_key(text.encode(), password=None)


@pytest.mark.parametrize("text", ["", "garbage", "-----BEGIN PRIVATE KEY-----\nAAAA\n"])
def test_corrupted_private_key(text):
    with pytest.raises(ValueError, match="corrupted"):
        pki.private_key_from_pem(text)


def test_csr_contains_identity_and_public_key(rsa_key):
    assert pki.verify_csr(pki.create_csr("ahmad", rsa_key)) == ("ahmad", rsa_key.public_key)


def test_csr_does_not_contain_private_key(rsa_key):
    _, _, der = pem.unarmor(pki.create_csr("ahmad", rsa_key).encode())
    for secret in (rsa_key.d, rsa_key.p, rsa_key.q):
        assert secret.to_bytes((secret.bit_length() + 7) // 8, "big") not in der


def test_csr_with_bad_signature(rsa_key):
    _, _, der = pem.unarmor(pki.create_csr("ahmad", rsa_key).encode())
    broken = der[:-1] + bytes([der[-1] ^ 1])
    with pytest.raises(pki.InvalidCSR, match="proof of possession"):
        pki.verify_csr(pem.armor("CERTIFICATE REQUEST", broken).decode())


@pytest.mark.parametrize("text", ["", "not a csr"])
def test_malformed_csr(text):
    with pytest.raises(pki.InvalidCSR):
        pki.verify_csr(text)


@pytest.mark.parametrize("name", ["", "../etc", "Ahmad Smith", "a" * 40])
def test_csr_with_invalid_identity(rsa_key, name):
    with pytest.raises(pki.InvalidCSR):
        pki.verify_csr(pki.create_csr(name, rsa_key))


def test_valid_certificate_yields_public_key(root, ahmad_cert, rsa_key):
    info = pki.verify_certificate(ahmad_cert, root, "ahmad")
    assert info.public_key == rsa_key.public_key
    assert info.identity == "ahmad" and info.issuer == "Test Root CA"


def test_certificate_fields(root, ahmad_cert):
    cert = ref_x509.load_pem_x509_certificate(ahmad_cert.encode())
    assert cert.serial_number > 0
    assert cert.not_valid_before_utc < cert.not_valid_after_utc
    usage = cert.extensions.get_extension_for_class(ref_x509.KeyUsage).value
    assert usage.digital_signature and usage.key_encipherment and not usage.key_cert_sign
    assert not cert.extensions.get_extension_for_class(ref_x509.BasicConstraints).value.ca


def test_serials_are_unique(root, ca_key, rsa_key):
    serials = {
        pki.read_unverified(
            pki.issue_certificate("ahmad", rsa_key.public_key, root, ca_key, 60)
        ).serial
        for _ in range(5)
    }
    assert len(serials) == 5


def test_expired(root, ahmad_cert):
    with pytest.raises(pki.CertificateExpired):
        pki.verify_certificate(ahmad_cert, root, "ahmad", now=pki.utcnow() + timedelta(hours=2))


def test_expired_allowed_only_on_request(root, ahmad_cert):
    later = pki.utcnow() + timedelta(hours=2)
    pki.verify_certificate(ahmad_cert, root, "ahmad", now=later, allow_expired=True)


def test_not_yet_valid(root, ca_key, ahmad_cert):
    with pytest.raises(pki.CertificateError):
        pki.verify_certificate(ahmad_cert, root, "ahmad", now=pki.utcnow() - timedelta(minutes=10))


def test_identity_mismatch(root, ahmad_cert):
    with pytest.raises(pki.IdentityMismatch):
        pki.verify_certificate(ahmad_cert, root, "martin")


def test_altered_signature(root, ahmad_cert):
    _, _, der = pem.unarmor(ahmad_cert.encode())
    broken = pem.armor("CERTIFICATE", der[:-1] + bytes([der[-1] ^ 1])).decode()
    with pytest.raises(pki.InvalidSignature):
        pki.verify_certificate(broken, root, "ahmad")


def test_altered_contents(root, ahmad_cert):
    _, _, der = pem.unarmor(ahmad_cert.encode())
    broken = pem.armor("CERTIFICATE", der.replace(b"ahmad", b"ahmaf")).decode()
    with pytest.raises(pki.InvalidSignature):
        pki.verify_certificate(broken, root, "ahmaf")


def test_untrusted_issuer(root, other_rsa_key, rsa_key):
    rogue_root = pki.create_root_certificate("Rogue CA", other_rsa_key)
    cert = pki.issue_certificate("ahmad", rsa_key.public_key, rogue_root, other_rsa_key, 3600)
    with pytest.raises(pki.UntrustedCertificate):
        pki.verify_certificate(cert, root, "ahmad")


def test_rogue_ca_with_the_same_name(root, other_rsa_key, rsa_key):
    rogue_root = pki.create_root_certificate("Test Root CA", other_rsa_key)
    cert = pki.issue_certificate("ahmad", rsa_key.public_key, rogue_root, other_rsa_key, 3600)
    with pytest.raises(pki.InvalidSignature):
        pki.verify_certificate(cert, root, "ahmad")


def test_ca_certificate_cannot_be_used_as_endpoint_certificate(root):
    with pytest.raises(pki.InvalidKeyUsage):
        pki.verify_certificate(root, root, "Test Root CA")


@pytest.mark.parametrize("text", ["", "nonsense", "-----BEGIN CERTIFICATE-----\nAAAA\n"])
def test_malformed_certificate(root, text):
    with pytest.raises(pki.MalformedCertificate):
        pki.verify_certificate(text, root, "ahmad")
