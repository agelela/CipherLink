"""Instances and the CA wired together in-process, through their real HTTP apps.

Every request goes through FastAPI routing, validation and error handling; only the TCP
socket is replaced. tests/test_integration.py repeats the main flows over real sockets.
"""

import base64
import json
import time
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from cipherlink import storage
from cipherlink.ca.app import create_app as create_ca_app
from cipherlink.ca.authority import CertificateAuthority
from cipherlink.crypto_core import rsa
from cipherlink.instance.app import create_app as create_instance_app
from cipherlink.instance.messaging import handshake_signed_bytes
from cipherlink.pki import certificates as pki


class FakeNetwork:
    """Routes requests by host name to in-process apps, and records everything sent."""

    def __init__(self):
        self.clients: dict[str, TestClient] = {}
        self.down: set[str] = set()
        self.traffic: list[tuple[str, str, dict | None]] = []

    def request(self, method, url, **kwargs):
        parts = urlsplit(url)
        kwargs.pop("timeout", None)
        if parts.hostname in self.down:
            raise httpx.ConnectError("connection refused")
        self.traffic.append((method, url, kwargs.get("json")))
        return self.clients[parts.hostname].request(method, parts.path, **kwargs)

    def last(self, suffix):
        return next(body for _, url, body in reversed(self.traffic) if url.endswith(suffix))


class World:
    def __init__(self, root, ca_key, keys):
        self.net = FakeNetwork()
        ca_dir = root / "ca"
        storage.write_text(ca_dir / "ca.key", pki.private_key_to_pem(ca_key))
        storage.write_text(ca_dir / "ca.crt", pki.create_root_certificate("Test Root CA", ca_key))
        storage.write_json(ca_dir / "registry.json", {})
        self.ca = CertificateAuthority(ca_dir, validity_seconds=3600)
        self.net.clients["ca"] = TestClient(create_ca_app(self.ca), raise_server_exceptions=False)
        self.apps, self.dirs, self.keys = {}, {}, keys
        for name, peer in (("ahmad", "martin"), ("martin", "ahmad")):
            directory = root / name
            storage.write_text(directory / "trusted_ca.crt", self.ca.certificate)
            storage.write_text(directory / "private.key", pki.private_key_to_pem(keys[name]))
            storage.write_json(
                directory / "config.json",
                {
                    "identity": name,
                    "host": name,
                    "port": 80,
                    "ca_url": "http://ca",
                    "peers": {peer: f"http://{peer}"},
                    "enrollment_token": self.ca.register_identity(name),
                },
            )
            self.dirs[name] = directory
            self.start(name)

    def start(self, name):
        app = create_instance_app(self.dirs[name], http=self.net, initialize_on_startup=False)
        self.apps[name] = app
        self.net.clients[name] = TestClient(app, raise_server_exceptions=False)

    def enroll_both(self):
        for app in self.apps.values():
            app.state.identity.ensure_certificate()

    def send(self, sender, recipient, text):
        return self.apps[sender].state.messenger.send(recipient, text)

    def inbox(self, name):
        history = self.apps[name].state.messenger.history()
        return [m["text"] for m in history if m["direction"] == "received"]

    def post(self, name, path, body):
        return self.net.clients[name].post(path, json=body)

    def replace_published_certificate(self, name, certificate):
        path = self.ca.directory / "registry.json"
        registry = storage.read_json(path)
        registry[name]["certificate"] = certificate
        storage.write_json(path, registry)


@pytest.fixture
def world(tmp_path, ca_key, rsa_key, other_rsa_key):
    w = World(tmp_path, ca_key, {"ahmad": rsa_key, "martin": other_rsa_key})
    w.enroll_both()
    return w


def code(response):
    return response.json()["error"]["code"]


def flip_b64(text):
    raw = bytearray(base64.b64decode(text))
    raw[0] ^= 1
    return base64.b64encode(raw).decode()


def app_error(callable_, *args):
    with pytest.raises(Exception) as caught:
        callable_(*args)
    return caught.value


# --- the happy path -----------------------------------------------------------------------


def test_a_to_b(world):
    world.send("ahmad", "martin", "hello martin")
    assert world.inbox("martin") == ["hello martin"]


def test_b_replies_to_a_with_its_own_verified_session(world):
    world.send("ahmad", "martin", "hello martin")
    world.send("martin", "ahmad", "hi ahmad")
    assert world.inbox("ahmad") == ["hi ahmad"]
    urls = [url for _, url, _ in world.net.traffic]
    assert "http://ca/certificates/ahmad" in urls and "http://ca/certificates/martin" in urls


def test_both_sides_derive_identical_keys(world):
    world.send("ahmad", "martin", "x")
    out = world.apps["ahmad"].state.messenger._outbound["martin"]
    inbound = world.apps["martin"].state.messenger._inbound[out.session_id]
    assert (out.enc_key, out.mac_key) == (inbound.enc_key, inbound.mac_key)


def test_directions_use_different_keys(world):
    world.send("ahmad", "martin", "x")
    world.send("martin", "ahmad", "y")
    a = world.apps["ahmad"].state.messenger._outbound["martin"]
    b = world.apps["martin"].state.messenger._outbound["ahmad"]
    assert a.enc_key != b.enc_key and a.mac_key != b.mac_key


def test_session_is_reused(world):
    for i in range(3):
        world.send("ahmad", "martin", f"message {i}")
    urls = [url for _, url, _ in world.net.traffic]
    assert urls.count("http://martin/handshake") == 1
    assert world.inbox("martin") == ["message 0", "message 1", "message 2"]


def test_unicode(world):
    world.send("ahmad", "martin", "مرحبا 👋 ünïcødé")
    assert world.inbox("martin") == ["مرحبا 👋 ünïcødé"]


def test_expired_session_triggers_new_handshake(world):
    world.send("ahmad", "martin", "one")
    world.apps["ahmad"].state.messenger._outbound["martin"].expires_at = time.time() - 1
    world.send("ahmad", "martin", "two")
    urls = [url for _, url, _ in world.net.traffic]
    assert urls.count("http://martin/handshake") == 2


def test_peer_restart_is_recovered(world):
    world.send("ahmad", "martin", "before")
    world.start("martin")  # martin loses all in-memory sessions
    world.send("ahmad", "martin", "after")
    assert world.inbox("martin") == ["after"]


def test_session_never_outlives_a_certificate(world):
    world.ca.validity_seconds = 90
    world.apps["martin"].state.identity.renew_now()
    world.send("ahmad", "martin", "x")
    session = world.apps["ahmad"].state.messenger._outbound["martin"]
    assert session.expires_at <= time.time() + 91


# --- what goes over the wire --------------------------------------------------------------


def test_plaintext_never_appears_in_traffic(world):
    secret = "the exam answers are in locker 42"
    world.send("ahmad", "martin", secret)
    wire = json.dumps(world.net.traffic)
    assert secret not in wire
    assert base64.b64encode(secret.encode()).decode() not in wire


def test_message_text_is_never_sent_to_the_ca(world):
    world.send("ahmad", "martin", "for martin only")
    to_ca = [(m, u, b) for m, u, b in world.net.traffic if "//ca/" in u]
    assert "for martin only" not in json.dumps(to_ca)
    assert not any("messages" in u or "handshake" in u for _, u, _ in to_ca)


def test_private_keys_never_appear_in_any_request(tmp_path, ca_key, rsa_key, other_rsa_key):
    w = World(tmp_path, ca_key, {"ahmad": rsa_key, "martin": other_rsa_key})
    w.enroll_both()
    w.apps["ahmad"].state.identity.renew_now()
    w.send("ahmad", "martin", "hi")
    w.send("martin", "ahmad", "hi back")
    wire = json.dumps(w.net.traffic)
    assert "PRIVATE KEY" not in wire
    for key in (rsa_key, other_rsa_key):
        for secret in (key.d, key.p, key.q):
            raw = secret.to_bytes((secret.bit_length() + 7) // 8, "big")
            assert str(secret) not in wire and raw.hex() not in wire
            assert base64.b64encode(raw).decode() not in wire


def test_enrollment_token_is_never_transmitted(world):
    wire = json.dumps(world.net.traffic)
    for name in ("ahmad", "martin"):
        assert world.apps[name].state.identity.config.enrollment_token not in wire


# --- initialization and renewal -----------------------------------------------------------


def test_startup_enrolls_when_no_certificate_exists(tmp_path, ca_key, rsa_key, other_rsa_key):
    w = World(tmp_path, ca_key, {"ahmad": rsa_key, "martin": other_rsa_key})
    identity = w.apps["ahmad"].state.identity
    assert identity.status()["state"] == "missing"
    w.apps["ahmad"].state.initialize()
    assert identity.status()["state"] == "valid"


def test_startup_generates_a_key_pair_when_none_exists(tmp_path, ca_key, rsa_key, other_rsa_key):
    w = World(tmp_path, ca_key, {"ahmad": rsa_key, "martin": other_rsa_key})
    (w.dirs["ahmad"] / "private.key").unlink()
    w.start("ahmad")
    w.apps["ahmad"].state.initialize()
    assert (w.dirs["ahmad"] / "private.key").exists()
    assert w.apps["ahmad"].state.identity.status()["state"] == "valid"


def test_valid_certificate_is_reused_on_restart(world):
    before = len(world.net.traffic)
    world.start("ahmad")
    world.apps["ahmad"].state.initialize()
    assert len(world.net.traffic) == before


def test_startup_renews_an_expired_certificate(tmp_path, ca_key, rsa_key, other_rsa_key):
    w = World(tmp_path, ca_key, {"ahmad": rsa_key, "martin": other_rsa_key})
    w.ca.validity_seconds = -5
    with pytest.raises(Exception, match="unacceptable certificate"):
        w.apps["ahmad"].state.identity.ensure_certificate()  # refuses to store a dead certificate
    published = w.ca.get_certificate("ahmad")
    storage.write_text(w.dirs["ahmad"] / "certificate.crt", published)
    assert w.apps["ahmad"].state.identity.status()["state"] == "expired"
    w.ca.validity_seconds = 3600
    w.apps["ahmad"].state.initialize()
    assert w.apps["ahmad"].state.identity.status()["state"] == "valid"
    assert w.net.last("/renew")


def test_corrupted_own_certificate_blocks_sending(world):
    (world.dirs["ahmad"] / "certificate.crt").write_text("scrambled")
    error = app_error(world.send, "ahmad", "martin", "x")
    assert (error.status, error.code) == (503, "local_certificate_invalid")
    assert world.inbox("martin") == []


def test_corrupted_private_key_is_reported_not_replaced(world):
    path = world.dirs["ahmad"] / "private.key"
    path.write_text("scrambled")
    world.start("ahmad")
    assert world.apps["ahmad"].state.identity.status()["state"] == "invalid"
    assert path.read_text() == "scrambled"


def test_rejected_enrollment(tmp_path, ca_key, rsa_key, other_rsa_key):
    w = World(tmp_path, ca_key, {"ahmad": rsa_key, "martin": other_rsa_key})
    config = storage.read_json(w.dirs["ahmad"] / "config.json")
    storage.write_json(w.dirs["ahmad"] / "config.json", config | {"enrollment_token": "wrong"})
    w.start("ahmad")
    error = app_error(w.apps["ahmad"].state.identity.ensure_certificate)
    assert (error.status, error.code) == (403, "enrollment_rejected")


def test_rejected_renewal(world):
    path = world.ca.directory / "registry.json"
    registry = storage.read_json(path)
    registry["ahmad"]["history"][-1]["fingerprint"] = "0" * 64
    storage.write_json(path, registry)
    error = app_error(world.apps["ahmad"].state.identity.renew_now)
    assert (error.status, error.code) == (403, "renewal_rejected")


# --- peer certificate problems: each must abort before any key is sent --------------------


def assert_send_aborted(world, expected_code):
    error = app_error(world.send, "ahmad", "martin", "must not be sent")
    assert error.code == expected_code
    assert not any(url.startswith("http://martin/") for _, url, _ in world.net.traffic)
    assert world.inbox("martin") == []


def test_peer_certificate_expired(world, ca_key, other_rsa_key):
    expired = pki.issue_certificate(
        "martin", other_rsa_key.public_key, world.ca.certificate, ca_key, -5
    )
    world.replace_published_certificate("martin", expired)
    assert_send_aborted(world, "certificate_expired")


def test_peer_certificate_for_someone_else(world):
    world.replace_published_certificate("martin", world.ca.get_certificate("ahmad"))
    assert_send_aborted(world, "identity_mismatch")


def test_peer_certificate_from_untrusted_ca(world, rsa_key):
    rogue_root = pki.create_root_certificate("Rogue CA", rsa_key)
    world.replace_published_certificate(
        "martin", pki.issue_certificate("martin", rsa_key.public_key, rogue_root, rsa_key, 3600)
    )
    assert_send_aborted(world, "untrusted_certificate")


def test_peer_certificate_with_invalid_signature(world, rsa_key):
    rogue_root = pki.create_root_certificate("Test Root CA", rsa_key)
    world.replace_published_certificate(
        "martin", pki.issue_certificate("martin", rsa_key.public_key, rogue_root, rsa_key, 3600)
    )
    assert_send_aborted(world, "invalid_signature")


def test_peer_certificate_malformed(world):
    world.replace_published_certificate("martin", "not a certificate")
    assert_send_aborted(world, "malformed_certificate")


def test_peer_certificate_missing(world):
    world.replace_published_certificate("martin", None)
    assert_send_aborted(world, "certificate_not_found")


def test_certificate_retrieval_failure(world):
    (world.ca.directory / "registry.json").write_text("{broken")
    assert_send_aborted(world, "certificate_retrieval_failed")


# --- availability -------------------------------------------------------------------------


def test_ca_down_blocks_new_sessions(world):
    world.net.down.add("ca")
    error = app_error(world.send, "ahmad", "martin", "x")
    assert (error.status, error.code) == (503, "ca_unavailable")
    assert world.inbox("martin") == []


def test_ca_down_does_not_break_an_established_session(world):
    world.send("ahmad", "martin", "one")
    world.net.down.add("ca")
    world.send("ahmad", "martin", "two")
    assert world.inbox("martin") == ["one", "two"]


def test_ca_down_on_the_receiving_side_refuses_the_handshake(world):
    original = world.apps["martin"].state.identity._call_ca

    def offline(*args, **kwargs):
        world.net.down.add("ca")
        try:
            return original(*args, **kwargs)
        finally:
            world.net.down.discard("ca")

    world.apps["martin"].state.identity._call_ca = offline
    error = app_error(world.send, "ahmad", "martin", "x")
    assert error.code == "key_exchange_failed" and "ca_unavailable" in error.message


def test_peer_unavailable(world):
    world.net.down.add("martin")
    error = app_error(world.send, "ahmad", "martin", "x")
    assert (error.status, error.code) == (503, "peer_unavailable")


def test_unknown_recipient(world):
    error = app_error(world.send, "ahmad", "carol", "x")
    assert (error.status, error.code) == (404, "unknown_peer")


# --- attacks on the handshake -------------------------------------------------------------


@pytest.fixture
def handshake(world):
    """A genuine, correctly signed handshake from ahmad that martin has not seen yet."""
    captured = {}
    messenger = world.apps["ahmad"].state.messenger

    def capture(peer, path, body):
        captured.update(body)
        raise RuntimeError("captured")

    real = messenger._post
    messenger._post = capture
    app_error(world.send, "ahmad", "martin", "x")
    messenger._post = real
    return captured


def resign(body, key):
    body["signature"] = base64.b64encode(rsa.sign(key, handshake_signed_bytes(body))).decode()
    return body


def test_genuine_handshake_accepted(world, handshake):
    assert world.post("martin", "/handshake", handshake).status_code == 201


def test_replayed_handshake(world, handshake):
    world.post("martin", "/handshake", handshake)
    response = world.post("martin", "/handshake", handshake)
    assert (response.status_code, code(response)) == (409, "replay_detected")


def test_unsigned_key_substitution(world, handshake, other_rsa_key):
    evil = rsa.oaep_encrypt(other_rsa_key.public_key, b"A" * 32, handshake["session_id"].encode())
    handshake["encrypted_key"] = base64.b64encode(evil).decode()
    response = world.post("martin", "/handshake", handshake)
    assert (response.status_code, code(response)) == (401, "invalid_handshake_signature")


def test_handshake_signed_by_the_wrong_key(world, handshake, other_rsa_key):
    response = world.post("martin", "/handshake", resign(handshake, other_rsa_key))
    assert (response.status_code, code(response)) == (401, "invalid_handshake_signature")


def test_handshake_from_unknown_identity(world, handshake):
    handshake["sender"] = "mallory"
    response = world.post("martin", "/handshake", handshake)
    assert (response.status_code, code(response)) == (401, "certificate_not_found")


def test_handshake_for_someone_else(world, handshake):
    handshake["recipient"] = "carol"
    response = world.post("martin", "/handshake", handshake)
    assert (response.status_code, code(response)) == (400, "wrong_recipient")


def test_stale_handshake(world, handshake):
    handshake["timestamp"] -= 3600
    response = world.post("martin", "/handshake", handshake)
    assert (response.status_code, code(response)) == (401, "stale_handshake")


def test_handshake_with_wrong_sender_fingerprint(world, handshake):
    handshake["sender_fingerprint"] = "0" * 64
    response = world.post("martin", "/handshake", handshake)
    assert (response.status_code, code(response)) == (401, "certificate_mismatch")


def test_handshake_for_an_old_recipient_certificate(world, handshake):
    world.apps["martin"].state.identity.renew_now()
    response = world.post("martin", "/handshake", handshake)
    assert (response.status_code, code(response)) == (409, "key_mismatch")


def test_session_key_encrypted_to_the_wrong_key(world, handshake, rsa_key):
    wrong = rsa.oaep_encrypt(rsa_key.public_key, b"A" * 32, handshake["session_id"].encode())
    handshake["encrypted_key"] = base64.b64encode(wrong).decode()
    response = world.post("martin", "/handshake", resign(handshake, rsa_key))
    assert (response.status_code, code(response)) == (400, "key_mismatch")


def test_session_key_of_the_wrong_length(world, handshake, rsa_key, other_rsa_key):
    short = rsa.oaep_encrypt(other_rsa_key.public_key, b"short", handshake["session_id"].encode())
    handshake["encrypted_key"] = base64.b64encode(short).decode()
    response = world.post("martin", "/handshake", resign(handshake, rsa_key))
    assert (response.status_code, code(response)) == (400, "invalid_key_exchange")


def test_forged_handshake_answer_is_rejected_by_the_initiator(world):
    class Forged:
        status_code = 201

        def json(self):
            junk = base64.b64encode(b"\x01" * 256).decode()
            return {"signature": junk, "confirmation": junk}

    world.apps["ahmad"].state.messenger._post = lambda *args: Forged()
    error = app_error(world.send, "ahmad", "martin", "x")
    assert error.code == "key_exchange_failed" and "not signed by" in error.message


# --- attacks on messages ------------------------------------------------------------------


@pytest.fixture
def payload(world):
    """A genuine encrypted message from ahmad that martin has not received yet."""
    world.send("ahmad", "martin", "first")
    captured = {}
    messenger = world.apps["ahmad"].state.messenger

    def capture(peer, path, body):
        captured.update(body)
        raise RuntimeError("captured")

    messenger._post = capture
    app_error(world.send, "ahmad", "martin", "second")
    return captured


def test_genuine_message_accepted(world, payload):
    assert world.post("martin", "/messages", payload).status_code == 201
    assert world.inbox("martin") == ["first", "second"]


def test_replayed_message(world, payload):
    world.post("martin", "/messages", payload)
    response = world.post("martin", "/messages", payload)
    assert (response.status_code, code(response)) == (409, "replay_detected")
    assert world.inbox("martin") == ["first", "second"]


@pytest.mark.parametrize("field", ["iv", "ciphertext", "tag"])
def test_tampered_message(world, payload, field):
    response = world.post("martin", "/messages", payload | {field: flip_b64(payload[field])})
    assert (response.status_code, code(response)) == (401, "integrity_failure")
    assert world.inbox("martin") == ["first"]


def test_tampered_sequence_number(world, payload):
    response = world.post("martin", "/messages", payload | {"seq": 999})
    assert (response.status_code, code(response)) == (401, "integrity_failure")
    assert world.post("martin", "/messages", payload).status_code == 201  # counter did not move


def test_tampered_sender(world, payload):
    response = world.post("martin", "/messages", payload | {"sender": "mallory"})
    assert (response.status_code, code(response)) == (401, "session_mismatch")


def test_unknown_session(world, payload):
    response = world.post("martin", "/messages", payload | {"session_id": "0" * 32})
    assert (response.status_code, code(response)) == (409, "unknown_session")


def test_message_on_expired_session(world, payload):
    world.apps["martin"].state.messenger._inbound[payload["session_id"]].expires_at = 0
    response = world.post("martin", "/messages", payload)
    assert (response.status_code, code(response)) == (409, "session_expired")


# --- HTTP surface -------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/messages", "/handshake"])
@pytest.mark.parametrize(
    "body", [b"", b"{", b"[]", b"null", b'{"version": 1}', b'{"version": "1", "seq": "x"}']
)
def test_malformed_requests(world, path, body):
    response = world.net.clients["martin"].post(
        path, content=body, headers={"content-type": "application/json"}
    )
    assert (response.status_code, code(response)) == (400, "malformed_request")


def test_invalid_base64(world, payload):
    response = world.post("martin", "/messages", payload | {"ciphertext": "***"})
    assert (response.status_code, code(response)) == (400, "malformed_request")


def test_public_endpoints(world):
    client = world.net.clients["martin"]
    assert client.get("/health").json()["status"] == "ok"
    assert client.get("/identity").json() == {"identity": "martin"}
    assert client.get("/certificate/status").json()["state"] == "valid"
    assert client.get("/nope").status_code == 404


def test_ui_api_is_refused_from_a_non_loopback_client(world):
    response = world.net.clients["martin"].get("/ui/api/state")
    assert (response.status_code, code(response)) == (403, "local_only")


@pytest.fixture
def ui(world):
    return TestClient(world.apps["ahmad"], base_url="http://127.0.0.1", client=("127.0.0.1", 50000))


def test_ui_state_contains_no_secrets(world, ui):
    world.send("ahmad", "martin", "hi")
    response = ui.get("/ui/api/state")
    assert response.status_code == 200
    session = world.apps["ahmad"].state.messenger._outbound["martin"]
    for secret in (
        session.enc_key.hex(),
        session.mac_key.hex(),
        "PRIVATE KEY",
        world.apps["ahmad"].state.identity.config.enrollment_token,
    ):
        assert secret not in response.text


def test_ui_send(world, ui):
    response = ui.post(
        "/ui/api/send",
        json={"recipient": "martin", "text": "from the GUI"},
        headers={"x-cipherlink-ui": "1"},
    )
    assert response.status_code == 201 and world.inbox("martin") == ["from the GUI"]


def test_ui_post_without_csrf_header(world, ui):
    response = ui.post("/ui/api/send", json={"recipient": "martin", "text": "x"})
    assert response.status_code == 403


def test_ui_rejects_a_foreign_host_header(world, ui):
    response = ui.get("/ui/api/state", headers={"host": "evil.example"})
    assert response.status_code == 403
