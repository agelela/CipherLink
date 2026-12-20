"""An instance's own identity: key pair, certificate, enrollment and renewal.

Also the client side of certificate retrieval + verification for peers.
"""

import base64
import logging
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path

import httpx

from .. import storage
from ..ca.authority import enrollment_proof, renewal_message
from ..crypto_core import rsa
from ..errors import AppError
from ..pki import certificates as pki

log = logging.getLogger("cipherlink.instance")


@dataclass(frozen=True)
class Config:
    identity: str
    host: str
    port: int
    ca_url: str
    peers: dict[str, str]  # peer identity -> base URL
    enrollment_token: str
    session_lifetime: int = 600

    @classmethod
    def load(cls, path: Path) -> "Config":
        raw = storage.read_json(path)
        try:
            config = cls(
                identity=str(raw["identity"]),
                host=str(raw["host"]),
                port=int(raw["port"]),
                ca_url=str(raw["ca_url"]).rstrip("/"),
                peers={str(k): str(v).rstrip("/") for k, v in raw["peers"].items()},
                enrollment_token=str(raw["enrollment_token"]),
                session_lifetime=int(raw.get("session_lifetime", 600)),
            )
        except (KeyError, TypeError, ValueError, AttributeError):
            raise storage.StorageError(f"{path.name} has missing or invalid fields") from None
        if not pki.valid_identity(config.identity):
            raise storage.StorageError(f"{path.name} contains an invalid identity")
        return config


class Activity:
    """Human-readable log of protocol steps, shown in the GUI. Never receives secrets."""

    def __init__(self):
        self._events: deque[dict] = deque(maxlen=300)
        self._lock = threading.Lock()
        self._next_id = 1

    def add(self, text: str, level: str = "info") -> None:
        with self._lock:
            event = {"id": self._next_id, "time": time.time(), "level": level, "text": text}
            self._events.append(event)
            self._next_id += 1
        log.info("%s", text)

    def list(self) -> list[dict]:
        with self._lock:
            return list(self._events)


def error_from_response(response) -> tuple[str, str]:
    """Extract (code, message) from another service's error response."""
    try:
        error = response.json()["error"]
        return str(error["code"]), str(error["message"])
    except (ValueError, KeyError, TypeError):
        return "http_error", f"HTTP {response.status_code}"


class Identity:
    def __init__(self, directory: Path, config: Config, http, activity: Activity):
        self.directory = Path(directory)
        self.config = config
        self.name = config.identity
        self.http = http
        self.activity = activity
        self._lock = threading.Lock()
        self._key: rsa.PrivateKey | None = None
        # The trust anchor comes from local configuration. It is never downloaded.
        self.trust_anchor = storage.read_text(self.directory / "trusted_ca.crt")
        try:
            pki.read_unverified(self.trust_anchor)
        except pki.CertificateError:
            raise storage.StorageError("trusted_ca.crt is corrupted") from None

    @property
    def _key_path(self) -> Path:
        return self.directory / "private.key"

    @property
    def _cert_path(self) -> Path:
        return self.directory / "certificate.crt"

    @property
    def key(self) -> rsa.PrivateKey:
        if self._key is None:
            if self._key_path.exists():
                try:
                    self._key = pki.private_key_from_pem(storage.read_text(self._key_path))
                except ValueError:
                    raise storage.StorageError("private.key is corrupted") from None
                self.activity.add("Loaded existing private key from local storage")
            else:
                self.activity.add("Generating RSA-2048 key pair ...")
                key = rsa.generate_keypair()
                storage.write_text(self._key_path, pki.private_key_to_pem(key), secret=True)
                self._key = key
                self.activity.add("Key pair generated; private key stored locally", "ok")
        return self._key

    # --- own certificate -----------------------------------------------------------------

    def status(self) -> dict:
        """State of our own certificate: missing, valid, expired or invalid. No side effects."""
        if not self._cert_path.exists():
            return {"state": "missing", "detail": "no certificate is stored", "certificate": None}
        details = None
        try:
            text = storage.read_text(self._cert_path)
            details = pki.read_unverified(text).to_public_dict()
            info = pki.verify_certificate(text, self.trust_anchor, self.name)
            if info.public_key != self.key.public_key:
                raise pki.InvalidPublicKey("certificate does not match the local private key")
        except pki.CertificateExpired as exc:
            return {"state": "expired", "detail": str(exc), "certificate": details}
        except (pki.CertificateError, storage.StorageError) as exc:
            return {"state": "invalid", "detail": str(exc), "certificate": details}
        return {"state": "valid", "detail": "signed by the trusted CA", "certificate": details}

    def ensure_certificate(self) -> pki.CertificateInfo:
        """Return our valid certificate, enrolling or renewing first if that is needed."""
        with self._lock:
            status = self.status()
            state = status["state"]
            if state == "missing":
                self.activity.add("No local certificate found: enrolling with the CA")
                self._enroll()
            elif state == "expired":
                self.activity.add(f"Local {status['detail']}: requesting renewal", "warn")
                self._renew()
            elif state == "invalid":
                raise AppError(
                    503,
                    "local_certificate_invalid",
                    f"own certificate is unusable: {status['detail']}",
                )
            return self._own_info()

    def renew_now(self) -> pki.CertificateInfo:
        with self._lock:
            if not self._cert_path.exists():
                self._enroll()
            else:
                self._renew()
            return self._own_info()

    def _own_info(self) -> pki.CertificateInfo:
        return pki.verify_certificate(
            storage.read_text(self._cert_path), self.trust_anchor, self.name
        )

    def _call_ca(self, method: str, path: str, **kwargs):
        try:
            response = self.http.request(method, self.config.ca_url + path, **kwargs)
        except httpx.HTTPError:
            self.activity.add("The CA cannot be reached", "error")
            raise AppError(
                503, "ca_unavailable", "the Certificate Authority is unavailable"
            ) from None
        return response

    def _enroll(self) -> None:
        csr = pki.create_csr(self.name, self.key)
        self.activity.add(f"Created CSR for '{self.name}' (identity + public key, self-signed)")
        body = {"csr": csr, "proof": enrollment_proof(self.config.enrollment_token, csr)}
        response = self._call_ca("POST", "/enroll", json=body)
        if response.status_code not in (200, 201):
            _, message = error_from_response(response)
            self.activity.add(f"CA rejected the enrollment: {message}", "error")
            raise AppError(403, "enrollment_rejected", f"the CA rejected the enrollment: {message}")
        self._accept_issued(response)

    def _renew(self) -> None:
        current = storage.read_text(self._cert_path)
        csr = pki.create_csr(self.name, self.key)
        timestamp = int(time.time())
        signature = rsa.sign(self.key, renewal_message(timestamp, current, csr))
        self.activity.add("Signed a renewal request with our private key")
        response = self._call_ca(
            "POST",
            "/renew",
            json={
                "csr": csr,
                "certificate": current,
                "timestamp": timestamp,
                "signature": base64.b64encode(signature).decode(),
            },
        )
        if response.status_code != 201:
            _, message = error_from_response(response)
            self.activity.add(f"CA rejected the renewal: {message}", "error")
            raise AppError(403, "renewal_rejected", f"the CA rejected the renewal: {message}")
        self._accept_issued(response)

    def _accept_issued(self, response) -> None:
        """Verify what the CA returned before storing it."""
        try:
            text = response.json()["certificate"]
            info = pki.verify_certificate(text, self.trust_anchor, self.name)
            if info.public_key != self.key.public_key:
                raise pki.InvalidPublicKey("issued certificate contains a different public key")
        except (ValueError, KeyError, TypeError, AttributeError, pki.CertificateError) as exc:
            reason = str(exc) if isinstance(exc, pki.CertificateError) else "unreadable response"
            self.activity.add(f"Refused the certificate returned by the CA: {reason}", "error")
            raise AppError(
                502, "invalid_ca_response", f"the CA returned an unacceptable certificate: {reason}"
            ) from None
        storage.write_text(self._cert_path, text)
        self.activity.add(f"Certificate {info.serial[:12]}… verified and stored", "ok")

    # --- peers' certificates -------------------------------------------------------------

    def fetch_peer_certificate(self, peer: str) -> pki.CertificateInfo:
        """Retrieve `peer`'s certificate from the CA and fully verify it.

        This is the only way the rest of the code obtains another party's public key.
        """
        if not pki.valid_identity(peer):
            raise AppError(400, "invalid_identity", "invalid identity name")
        self.activity.add(f"Requesting the certificate of '{peer}' from the CA")
        response = self._call_ca("GET", f"/certificates/{peer}")
        if response.status_code == 404:
            self.activity.add(f"The CA has no certificate for '{peer}'", "error")
            raise AppError(404, "certificate_not_found", f"the CA has no certificate for '{peer}'")
        if response.status_code != 200:
            self.activity.add(f"Certificate retrieval for '{peer}' failed", "error")
            raise AppError(
                502, "certificate_retrieval_failed", f"the CA answered HTTP {response.status_code}"
            )
        try:
            text = response.json()["certificate"]
            if not isinstance(text, str):
                raise TypeError
        except (ValueError, KeyError, TypeError):
            raise AppError(
                502, "certificate_retrieval_failed", "the CA returned an unreadable response"
            ) from None
        try:
            info = pki.verify_certificate(text, self.trust_anchor, peer)
        except pki.CertificateError as exc:
            self.activity.add(f"REJECTED certificate of '{peer}': {exc}. Aborting.", "error")
            raise AppError(403, exc.code, f"certificate of '{peer}' rejected: {exc}") from None
        self.activity.add(
            f"Certificate of '{peer}' verified: CA signature, validity period, identity, key usage",
            "ok",
        )
        return info
