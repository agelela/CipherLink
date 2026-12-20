"""The complete system as real processes: one CA and two instances, talking over real HTTP.

Nothing is mocked or simulated. Each service is a separate `python -m cipherlink ...` process.
"""

import json
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

UI = {"x-cipherlink-ui": "1"}


def free_ports(count: int) -> int:
    """Find `count` consecutive free ports and return the first."""
    while True:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            first = probe.getsockname()[1]
        sockets = []
        try:
            for offset in range(count):
                s = socket.socket()
                s.bind(("127.0.0.1", first + offset))
                sockets.append(s)
            return first
        except OSError:
            continue
        finally:
            for s in sockets:
                s.close()


class System:
    def __init__(self, root: Path, validity: int):
        self.root, self.validity = root, validity
        self.data = root / "data"
        self.logs = root / "logs"
        self.logs.mkdir()
        self.procs: dict[str, subprocess.Popen] = {}
        first = free_ports(3)
        self.ports = {"ca": first, "ahmad": first + 1, "martin": first + 2}
        self.http = httpx.Client(timeout=30, trust_env=False)
        self.cli("setup", "--ca-port", str(first), "--first-port", str(first + 1))

    def cli(self, *args) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-m", "cipherlink", "--data", str(self.data), *args],
            capture_output=True, text=True, timeout=120, check=False,
        )  # fmt: skip

    def url(self, name: str) -> str:
        return f"http://127.0.0.1:{self.ports[name]}"

    def start(self, name: str) -> None:
        args = ["ca", "--validity", str(self.validity)] if name == "ca" else ["instance", name]
        log = open(self.logs / f"{name}.log", "ab")
        self.procs[name] = subprocess.Popen(
            [sys.executable, "-m", "cipherlink", "--data", str(self.data), *args],
            stdout=log, stderr=subprocess.STDOUT,
        )  # fmt: skip
        self.wait_healthy(name)

    def stop(self, name: str) -> None:
        proc = self.procs.pop(name, None)
        if proc:
            proc.terminate()
            proc.wait(timeout=15)

    def wait_healthy(self, name: str, timeout: float = 30) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                if self.http.get(self.url(name) + "/health").status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        raise AssertionError(f"{name} did not start:\n" + (self.logs / f"{name}.log").read_text())

    def wait_certificate(self, name: str, state: str = "valid", timeout: float = 60) -> dict:
        deadline = time.time() + timeout
        while time.time() < deadline:
            status = self.http.get(self.url(name) + "/certificate/status").json()
            if status["state"] == state:
                return status
            time.sleep(0.3)
        raise AssertionError(f"{name} certificate never became {state}: {status}")

    def start_all(self) -> None:
        self.start("ca")
        self.start("ahmad")
        self.start("martin")
        self.wait_certificate("ahmad")
        self.wait_certificate("martin")

    def send(self, sender: str, recipient: str, text: str) -> httpx.Response:
        return self.http.post(
            self.url(sender) + "/ui/api/send",
            json={"recipient": recipient, "text": text},
            headers=UI,
        )

    def ui(self, name: str, path: str, **body) -> httpx.Response:
        return self.http.post(self.url(name) + "/ui/api/" + path, json=body, headers=UI)

    def state(self, name: str) -> dict:
        return self.http.get(self.url(name) + "/ui/api/state").json()

    def inbox(self, name: str) -> list[dict]:
        return [m for m in self.state(name)["messages"] if m["direction"] == "received"]

    def close(self) -> None:
        for name in list(self.procs):
            self.stop(name)
        self.http.close()


@pytest.fixture(scope="module")
def system(tmp_path_factory):
    s = System(tmp_path_factory.mktemp("system"), validity=3600)
    try:
        s.start_all()
        yield s
    finally:
        s.close()


def error_code(response: httpx.Response) -> str:
    return response.json()["error"]["code"]


def test_all_services_are_running_as_separate_processes(system):
    assert len({p.pid for p in system.procs.values()}) == 3
    for name in ("ca", "ahmad", "martin"):
        assert system.http.get(system.url(name) + "/health").json()["status"] == "ok"


def test_both_instances_enrolled_and_hold_valid_certificates(system):
    for name in ("ahmad", "martin"):
        status = system.http.get(system.url(name) + "/certificate/status").json()
        assert status["state"] == "valid"
        assert status["certificate"]["identity"] == name
        assert (system.data / name / "certificate.crt").exists()
        assert "BEGIN PRIVATE KEY" in (system.data / name / "private.key").read_text()


def test_the_ca_never_received_a_private_key_and_holds_no_instance_keys(system):
    ca_files = "".join(
        p.read_text(errors="ignore") for p in (system.data / "ca").glob("*") if p.is_file()
    )
    assert ca_files.count("BEGIN PRIVATE KEY") == 1  # the CA's own key and nothing else
    ahmad_key = (system.data / "ahmad" / "private.key").read_text()
    assert ahmad_key.strip().splitlines()[1] not in ca_files


def test_ca_status_page_and_api(system):
    status = system.http.get(system.url("ca") + "/status").json()
    assert {i["identity"]: i["state"] for i in status["identities"]} == {
        "ahmad": "valid",
        "martin": "valid",
    }
    assert (
        "<title>CipherLink Certificate Authority</title>"
        in system.http.get(system.url("ca") + "/").text
    )


def test_ahmad_to_martin_and_martin_reply(system):
    assert system.send("ahmad", "martin", "hello from ahmad").status_code == 201
    assert [m["text"] for m in system.inbox("martin")] == ["hello from ahmad"]
    assert system.send("martin", "ahmad", "hello back").status_code == 201
    assert [m["text"] for m in system.inbox("ahmad")] == ["hello back"]


def test_the_message_on_the_wire_is_encrypted(system):
    received = system.inbox("martin")[0]
    wire = json.dumps(received["wire"])
    assert "hello from ahmad" not in wire
    assert {"iv", "ciphertext", "tag", "session_id", "seq"} <= set(received["wire"])


def test_activity_log_shows_the_protocol_steps_and_no_secrets(system):
    text = json.dumps(system.state("ahmad")["activity"])
    for step in ("Requesting the certificate of 'martin'", "verified", "RSA-OAEP", "AES-128-CBC"):
        assert step in text
    assert "PRIVATE KEY" not in text


def test_tampered_and_replayed_messages_over_real_http(system):
    genuine = system.inbox("martin")[0]["wire"]
    replay = system.http.post(system.url("martin") + "/messages", json=genuine)
    assert (replay.status_code, error_code(replay)) == (409, "replay_detected")
    forged = genuine | {"seq": genuine["seq"] + 1, "tag": "A" * 43 + "="}
    response = system.http.post(system.url("martin") + "/messages", json=forged)
    assert (response.status_code, error_code(response)) == (401, "integrity_failure")


def test_malformed_requests_over_real_http(system):
    for path in ("/messages", "/handshake"):
        response = system.http.post(
            system.url("martin") + path,
            content=b"{nonsense",
            headers={"content-type": "application/json"},
        )
        assert (response.status_code, error_code(response)) == (400, "malformed_request")
    assert system.http.post(system.url("ca") + "/enroll", json={"csr": 1}).status_code == 400


def test_gui_is_served_and_local_only(system):
    page = system.http.get(system.url("ahmad") + "/")
    assert page.status_code == 200 and "CipherLink" in page.text
    assert system.http.get(system.url("ahmad") + "/static/app.js").status_code == 200
    # A request that names a different host (DNS rebinding) must be refused.
    refused = system.http.get(system.url("ahmad") + "/ui/api/state", headers={"host": "evil.test"})
    assert refused.status_code == 403


def test_invalid_certificate_is_rejected_and_nothing_is_sent(system):
    assert system.cli("demo", "tamper", "martin").returncode == 0
    try:
        system.ui("ahmad", "end-session", peer="martin")
        before = len(system.inbox("martin"))
        response = system.send("ahmad", "martin", "must never arrive")
        assert (response.status_code, error_code(response)) == (403, "invalid_signature")
        assert len(system.inbox("martin")) == before
        verify = system.ui("ahmad", "verify", peer="martin")
        assert verify.status_code == 403
    finally:
        assert system.cli("demo", "restore", "martin").returncode == 0
    assert system.send("ahmad", "martin", "works again").status_code == 201


def test_unknown_recipient_and_missing_certificate(system):
    assert system.send("ahmad", "carol", "x").status_code == 404
    system.ui("ahmad", "end-session", peer="martin")
    registry = system.data / "ca" / "registry.json"
    original = registry.read_text()
    data = json.loads(original)
    data["martin"]["certificate"] = None
    registry.write_text(json.dumps(data))
    try:
        response = system.send("ahmad", "martin", "x")
        assert (response.status_code, error_code(response)) == (404, "certificate_not_found")
    finally:
        registry.write_text(original)


def test_ca_unavailability(system):
    assert system.send("ahmad", "martin", "session is open").status_code == 201
    system.stop("ca")
    try:
        # An established session keeps working: it was authenticated while the CA was up.
        assert system.send("ahmad", "martin", "still works").status_code == 201
        # But no new session can be started, and nothing is trusted without the CA.
        system.ui("ahmad", "end-session", peer="martin")
        response = system.send("ahmad", "martin", "must not be sent")
        assert (response.status_code, error_code(response)) == (503, "ca_unavailable")
        state = system.state("ahmad")
        assert state["ca"]["online"] is False
        assert "must not be sent" not in [m["text"] for m in state["messages"]]
        assert system.ui("ahmad", "renew").status_code == 503
    finally:
        system.start("ca")
    assert system.send("ahmad", "martin", "after the CA came back").status_code == 201


def test_instance_restart_keeps_identity_and_reconnects(system):
    cert_before = system.http.get(system.url("martin") + "/certificate/status").json()
    system.stop("martin")
    response = system.send("ahmad", "martin", "x")
    assert (response.status_code, error_code(response)) == (503, "peer_unavailable")
    system.start("martin")
    cert_after = system.wait_certificate("martin")
    assert (
        cert_after["certificate"]["serial"] == cert_before["certificate"]["serial"]
    )  # no re-enroll
    assert system.send("ahmad", "martin", "after martin restarted").status_code == 201
    assert system.inbox("martin")[-1]["text"] == "after martin restarted"


# --- expiry and renewal with a real, short certificate lifetime ----------------------------


@pytest.fixture(scope="module")
def short_lived(tmp_path_factory):
    s = System(tmp_path_factory.mktemp("short"), validity=14)
    try:
        s.start_all()
        yield s
    finally:
        s.close()


def test_certificate_expiry_renewal_and_rejection_of_an_expired_peer(short_lived):
    s = short_lived
    first = s.wait_certificate("ahmad")["certificate"]
    assert s.send("ahmad", "martin", "before expiry").status_code == 201

    time.sleep(15)  # both certificates (14 s) expire now
    assert s.http.get(s.url("ahmad") + "/certificate/status").json()["state"] == "expired"
    assert s.http.get(s.url("martin") + "/certificate/status").json()["state"] == "expired"

    # Ahmad renews before sending (her certificate is expired), but Martin has not renewed.
    # So Ahmad must refuse to talk to Martin, and nothing is delivered.
    response = s.send("ahmad", "martin", "to an expired peer")
    assert (response.status_code, error_code(response)) == (403, "certificate_expired")
    renewed = s.http.get(s.url("ahmad") + "/certificate/status").json()
    assert renewed["state"] == "valid" and renewed["certificate"]["serial"] != first["serial"]

    # Martin renews himself, and the conversation resumes.
    assert s.ui("martin", "renew").status_code == 200
    assert s.send("ahmad", "martin", "after renewal").status_code == 201
    assert [m["text"] for m in s.inbox("martin")] == ["before expiry", "after renewal"]
    history = s.http.get(s.url("ca") + "/status").json()["identities"]
    assert [h["kind"] for h in next(i for i in history if i["identity"] == "ahmad")["history"]] == [
        "enrollment",
        "renewal",
    ]


def test_restart_with_an_expired_certificate_renews_at_startup(short_lived):
    s = short_lived
    s.wait_certificate("ahmad", "valid")
    s.stop("martin")
    time.sleep(15)
    s.start("martin")
    status = s.wait_certificate("martin", "valid")  # initialization noticed and renewed it
    assert status["certificate"]["identity"] == "martin"
    history = next(
        i
        for i in s.http.get(s.url("ca") + "/status").json()["identities"]
        if i["identity"] == "martin"
    )["history"]
    assert [h["kind"] for h in history][-1] == "renewal"
