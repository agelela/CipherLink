"""The CA service: lifecycle, authorization, and its HTTP status codes."""

import base64
import time
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from cipherlink import storage
from cipherlink.ca.app import create_app
from cipherlink.ca.authority import CertificateAuthority, enrollment_proof, renewal_message
from cipherlink.crypto_core import rsa
from cipherlink.pki import certificates as pki


@pytest.fixture
def ca(tmp_path, ca_key):
    storage.write_text(tmp_path / "ca.key", pki.private_key_to_pem(ca_key))
    storage.write_text(tmp_path / "ca.crt", pki.create_root_certificate("Test Root CA", ca_key))
    storage.write_json(tmp_path / "registry.json", {})
    return CertificateAuthority(tmp_path, validity_seconds=3600)


@pytest.fixture
def token(ca):
    return ca.register_identity("ahmad")


@pytest.fixture
def client(ca):
    return TestClient(create_app(ca), raise_server_exceptions=False)


def enroll(client, key, token, identity="ahmad"):
    csr = pki.create_csr(identity, key)
    return client.post("/enroll", json={"csr": csr, "proof": enrollment_proof(token, csr)})


def renew(client, certificate, signing_key, csr_key=None, identity="ahmad", timestamp=None):
    csr = pki.create_csr(identity, csr_key or signing_key)
    timestamp = int(time.time()) if timestamp is None else timestamp
    signature = rsa.sign(signing_key, renewal_message(timestamp, certificate, csr))
    return client.post(
        "/renew",
        json={
            "csr": csr,
            "certificate": certificate,
            "timestamp": timestamp,
            "signature": base64.b64encode(signature).decode(),
        },
    )


def code(response):
    return response.json()["error"]["code"]


# --- initialization -----------------------------------------------------------------------


def test_initialize_creates_key_and_self_signed_root(tmp_path):
    ca = CertificateAuthority.initialize(tmp_path / "ca")
    key = pki.private_key_from_pem(storage.read_text(tmp_path / "ca" / "ca.key"))
    info = pki.read_unverified(ca.certificate)
    assert info.public_key == key.public_key
    assert info.identity == info.issuer == "CipherLink Root CA"
    with pytest.raises(storage.StorageError, match="already exists"):
        CertificateAuthority.initialize(tmp_path / "ca")


def test_mismatched_key_and_certificate_refused(tmp_path, ca, other_rsa_key):
    storage.write_text(tmp_path / "ca.key", pki.private_key_to_pem(other_rsa_key))
    with pytest.raises(storage.StorageError, match="does not match"):
        CertificateAuthority(tmp_path)


def test_corrupted_ca_key_refused(tmp_path, ca):
    storage.write_text(tmp_path / "ca.key", "junk")
    with pytest.raises(storage.StorageError, match="corrupted"):
        CertificateAuthority(tmp_path)


# --- enrollment ---------------------------------------------------------------------------


def test_successful_enrollment(ca, client, token, rsa_key):
    response = enroll(client, rsa_key, token)
    assert response.status_code == 201
    info = pki.verify_certificate(response.json()["certificate"], ca.certificate, "ahmad")
    assert info.public_key == rsa_key.public_key


def test_wrong_token(client, token, rsa_key):
    response = enroll(client, rsa_key, "wrong-token")
    assert (response.status_code, code(response)) == (403, "enrollment_rejected")


def test_unregistered_identity(client, token, rsa_key):
    response = enroll(client, rsa_key, token, identity="mallory")
    assert (response.status_code, code(response)) == (403, "enrollment_rejected")


def test_token_for_one_identity_cannot_claim_another(ca, client, token, rsa_key):
    ca.register_identity("martin")
    assert enroll(client, rsa_key, token, identity="martin").status_code == 403


def test_proof_is_bound_to_the_csr(client, token, rsa_key, other_rsa_key):
    stolen = enrollment_proof(token, pki.create_csr("ahmad", rsa_key))
    attacker_csr = pki.create_csr("ahmad", other_rsa_key)
    response = client.post("/enroll", json={"csr": attacker_csr, "proof": stolen})
    assert response.status_code == 403


def test_retry_with_same_key_returns_same_certificate(client, token, rsa_key):
    first, second = enroll(client, rsa_key, token), enroll(client, rsa_key, token)
    assert (first.status_code, second.status_code) == (201, 200)
    assert first.json() == second.json()


def test_token_cannot_enroll_a_second_key(client, token, rsa_key, other_rsa_key):
    enroll(client, rsa_key, token)
    response = enroll(client, other_rsa_key, token)
    assert (response.status_code, code(response)) == (409, "already_enrolled")


def test_invalid_csr(client, token):
    response = client.post("/enroll", json={"csr": "nope", "proof": "a" * 64})
    assert (response.status_code, code(response)) == (400, "invalid_csr")


@pytest.mark.parametrize(
    "body",
    [{}, {"csr": "x"}, {"proof": "a" * 64}, {"csr": "x", "proof": "short"},
     {"csr": "x", "proof": "a" * 64, "private_key": "nope"}],
)  # fmt: skip
def test_malformed_or_incomplete_enrollment_body(client, body):
    response = client.post("/enroll", json=body)
    assert (response.status_code, code(response)) == (400, "malformed_request")


def test_body_that_is_not_json(client):
    response = client.post("/enroll", content=b"{{{", headers={"content-type": "application/json"})
    assert response.status_code == 400


# --- retrieval ----------------------------------------------------------------------------


def test_successful_retrieval(client, token, rsa_key):
    issued = enroll(client, rsa_key, token).json()["certificate"]
    response = client.get("/certificates/ahmad")
    assert response.status_code == 200 and response.json()["certificate"] == issued


def test_registered_but_not_enrolled(client, token):
    assert client.get("/certificates/ahmad").status_code == 404


def test_unknown_identity(client):
    response = client.get("/certificates/nobody")
    assert (response.status_code, code(response)) == (404, "certificate_not_found")


def test_invalid_identity_name(client):
    response = client.get("/certificates/NOT%20VALID")
    assert (response.status_code, code(response)) == (400, "invalid_identity")


def test_corrupted_registry_gives_clean_500(ca, client):
    (ca.directory / "registry.json").write_text("{broken")
    response = client.get("/certificates/ahmad")
    assert (response.status_code, code(response)) == (500, "ca_storage_error")


# --- renewal ------------------------------------------------------------------------------


@pytest.fixture
def issued(client, token, rsa_key):
    return enroll(client, rsa_key, token).json()["certificate"]


def test_successful_renewal(ca, client, issued, rsa_key):
    response = renew(client, issued, rsa_key)
    assert response.status_code == 201
    renewed = response.json()["certificate"]
    assert pki.read_unverified(renewed).serial != pki.read_unverified(issued).serial
    assert client.get("/certificates/ahmad").json()["certificate"] == renewed


def test_expired_certificate_can_be_renewed(ca, client, token, rsa_key, monkeypatch):
    ca.validity_seconds = -5
    expired = enroll(client, rsa_key, token).json()["certificate"]
    with pytest.raises(pki.CertificateExpired):
        pki.verify_certificate(expired, ca.certificate, "ahmad")
    ca.validity_seconds = 3600
    response = renew(client, expired, rsa_key)
    assert response.status_code == 201
    pki.verify_certificate(response.json()["certificate"], ca.certificate, "ahmad")


def test_renewal_signed_by_someone_else(client, issued, other_rsa_key):
    response = renew(client, issued, other_rsa_key)
    assert (response.status_code, code(response)) == (403, "renewal_rejected")


def test_renewal_for_a_different_identity(client, issued, rsa_key):
    assert renew(client, issued, rsa_key, identity="martin").status_code == 403


def test_renewal_with_superseded_certificate(client, issued, rsa_key):
    assert renew(client, issued, rsa_key).status_code == 201
    response = renew(client, issued, rsa_key)
    assert (response.status_code, code(response)) == (409, "renewal_rejected")


def test_renewal_with_stale_timestamp(client, issued, rsa_key):
    old = int(time.time() - timedelta(hours=1).total_seconds())
    assert renew(client, issued, rsa_key, timestamp=old).status_code == 403


def test_renewal_with_forged_certificate(client, issued, other_rsa_key):
    rogue_root = pki.create_root_certificate("Rogue", other_rsa_key)
    forged = pki.issue_certificate("ahmad", other_rsa_key.public_key, rogue_root, other_rsa_key, 60)
    assert renew(client, forged, other_rsa_key).status_code == 403


def test_renewal_signature_not_base64(client, issued):
    body = {"csr": "x", "certificate": issued, "timestamp": 1, "signature": "!!!"}
    assert client.post("/renew", json=body).status_code == 400


def test_renewal_missing_fields(client):
    assert client.post("/renew", json={"csr": "x"}).status_code == 400


# --- status -------------------------------------------------------------------------------


def test_health(client):
    assert client.get("/health").json() == {"status": "ok", "service": "ca"}


def test_status_shows_lifecycle_and_no_secrets(ca, client, token, rsa_key):
    assert client.get("/status").json()["identities"][0]["state"] == "not enrolled"
    enroll(client, rsa_key, token)
    response = client.get("/status")
    entry = response.json()["identities"][0]
    assert entry["state"] == "valid" and entry["history"][0]["kind"] == "enrollment"
    assert token not in response.text and "PRIVATE" not in response.text
