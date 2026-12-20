"""CA logic: identity registry, enrollment, renewal and retrieval. No HTTP code here."""

import logging
import secrets
import threading
import time
from pathlib import Path

from .. import storage
from ..crypto_core import rsa
from ..crypto_core.integrity import constant_time_equal, hmac_sha256
from ..crypto_core.sha256 import sha256
from ..errors import AppError
from ..pki import certificates as pki

log = logging.getLogger("cipherlink.ca")

DEFAULT_VALIDITY_SECONDS = 24 * 3600
RENEWAL_MAX_CLOCK_DIFFERENCE = 120  # seconds


def enrollment_proof(token: str, csr: str) -> str:
    """Proof that the requester knows the enrollment token, bound to this exact CSR.

    The token itself never travels over the network.
    """
    return hmac_sha256(token.encode(), b"cipherlink-enroll-v1\n" + csr.encode()).hex()


def renewal_message(timestamp: int, certificate: str, csr: str) -> bytes:
    """The bytes an instance signs with its existing private key to request a renewal."""
    digest = sha256(certificate.encode()).hex()
    return f"cipherlink-renew-v1\n{timestamp}\n{digest}\n{csr}".encode()


class CertificateAuthority:
    def __init__(self, directory: Path, validity_seconds: int = DEFAULT_VALIDITY_SECONDS):
        self.directory = Path(directory)
        self.validity_seconds = validity_seconds
        self.certificate = storage.read_text(self.directory / "ca.crt")
        try:
            self._key = pki.private_key_from_pem(storage.read_text(self.directory / "ca.key"))
        except ValueError:
            raise storage.StorageError("ca.key is corrupted") from None
        if pki.read_unverified(self.certificate).public_key != self._key.public_key:
            raise storage.StorageError("ca.key does not match ca.crt")
        self._lock = threading.Lock()

    @classmethod
    def initialize(
        cls, directory: Path, name: str = "CipherLink Root CA"
    ) -> "CertificateAuthority":
        """Generate the CA key pair and self-signed root certificate. Refuses to overwrite."""
        directory = Path(directory)
        if (directory / "ca.key").exists():
            raise storage.StorageError(f"a CA already exists in {directory}")
        key = rsa.generate_keypair()
        storage.write_text(directory / "ca.key", pki.private_key_to_pem(key), secret=True)
        storage.write_text(directory / "ca.crt", pki.create_root_certificate(name, key))
        storage.write_json(directory / "registry.json", {}, secret=True)
        return cls(directory)

    # --- registry ------------------------------------------------------------------------

    @property
    def _registry_path(self) -> Path:
        return self.directory / "registry.json"

    def _load_registry(self) -> dict:
        try:
            return storage.read_json(self._registry_path)
        except storage.StorageError as exc:
            log.error("registry unreadable: %s", exc)
            raise AppError(500, "ca_storage_error", "the CA's records are unreadable") from None

    def _save_registry(self, registry: dict) -> None:
        storage.write_json(self._registry_path, registry, secret=True)

    def register_identity(self, identity: str) -> str:
        """Administrative action: allow `identity` to enroll. Returns its enrollment token."""
        if not pki.valid_identity(identity):
            raise ValueError("identity must be lowercase letters, digits, '-' or '_'")
        with self._lock:
            registry = self._load_registry()
            if identity in registry:
                raise ValueError(f"'{identity}' is already registered")
            token = secrets.token_urlsafe(24)
            registry[identity] = {"token": token, "certificate": None, "history": []}
            self._save_registry(registry)
        return token

    def unregister_identity(self, identity: str) -> None:
        """Administrative action: remove an identity and its certificate from the registry."""
        if not pki.valid_identity(identity):
            raise ValueError("identity must be lowercase letters, digits, '-' or '_'")
        with self._lock:
            registry = self._load_registry()
            if identity not in registry:
                raise ValueError(f"'{identity}' is not registered")
            del registry[identity]
            self._save_registry(registry)

    def _issue(self, identity: str, key: rsa.PublicKey, record: dict, kind: str) -> str:
        certificate = pki.issue_certificate(
            identity, key, self.certificate, self._key, self.validity_seconds
        )
        info = pki.read_unverified(certificate)
        record["certificate"] = certificate
        record["history"].append(
            {
                "kind": kind,
                "serial": info.serial,
                "fingerprint": info.fingerprint,
                "not_before": info.not_before.isoformat(),
                "not_after": info.not_after.isoformat(),
            }
        )
        log.info("%s certificate for '%s', serial %s", kind, identity, info.serial)
        return certificate

    # --- operations exposed over HTTP ----------------------------------------------------

    def enroll(self, csr: str, proof: str) -> tuple[str, bool]:
        """Return (certificate, newly_issued) or raise AppError."""
        try:
            identity, public_key = pki.verify_csr(csr)
        except pki.InvalidCSR as exc:
            raise AppError(400, "invalid_csr", str(exc)) from None

        with self._lock:
            registry = self._load_registry()
            record = registry.get(identity)
            # One answer for "unknown identity" and "wrong token", so identities
            # cannot be probed.
            token = record["token"] if record else secrets.token_urlsafe(24)
            expected = enrollment_proof(token, csr)
            if not constant_time_equal(expected.encode(), proof.encode()) or record is None:
                log.warning("rejected enrollment for '%s': not authorized", identity)
                raise AppError(
                    403, "enrollment_rejected", "not authorized to enroll for this identity"
                )

            existing = record["certificate"]
            if existing is not None:
                current = pki.read_unverified(existing)
                if current.public_key == public_key and not current.is_expired():
                    return existing, False  # a retry after a lost response
                raise AppError(
                    409,
                    "already_enrolled",
                    "this identity already has a certificate; the token cannot be used again",
                )

            certificate = self._issue(identity, public_key, record, "enrollment")
            self._save_registry(registry)
            return certificate, True

    def renew(self, csr: str, certificate: str, timestamp: int, signature: bytes) -> str:
        """Issue a new certificate to the holder of the private key of the current one."""
        try:
            identity, new_key = pki.verify_csr(csr)
        except pki.InvalidCSR as exc:
            raise AppError(400, "invalid_csr", str(exc)) from None

        if abs(time.time() - timestamp) > RENEWAL_MAX_CLOCK_DIFFERENCE:
            raise AppError(403, "renewal_rejected", "renewal request timestamp is too old or new")
        try:
            presented = pki.verify_certificate(
                certificate, self.certificate, identity, allow_expired=True
            )
        except pki.CertificateError as exc:
            raise AppError(
                403, "renewal_rejected", f"presented certificate refused: {exc}"
            ) from None
        if not rsa.verify(
            presented.public_key, renewal_message(timestamp, certificate, csr), signature
        ):
            raise AppError(
                403, "renewal_rejected", "request is not signed by the certificate's private key"
            )

        with self._lock:
            registry = self._load_registry()
            record = registry.get(identity)
            if record is None or record["certificate"] is None:
                raise AppError(403, "renewal_rejected", "identity has no certificate to renew")
            latest = record["history"][-1]["fingerprint"]
            if presented.fingerprint != latest:
                raise AppError(
                    409,
                    "renewal_rejected",
                    "the presented certificate is not the most recent one for this identity",
                )
            renewed = self._issue(identity, new_key, record, "renewal")
            self._save_registry(registry)
            return renewed

    def get_certificate(self, identity: str) -> str:
        if not pki.valid_identity(identity):
            raise AppError(400, "invalid_identity", "invalid identity name")
        record = self._load_registry().get(identity)
        if record is None or record["certificate"] is None:
            raise AppError(
                404, "certificate_not_found", f"no certificate is on file for '{identity}'"
            )
        return record["certificate"]

    def status(self) -> dict:
        """Public summary for the status page. Contains no tokens and no private keys."""
        root = pki.read_unverified(self.certificate)
        now = pki.utcnow()
        identities = []
        for identity, record in self._load_registry().items():
            entry = {"identity": identity, "state": "not enrolled", "history": record["history"]}
            if record["certificate"]:
                try:
                    info = pki.verify_certificate(record["certificate"], self.certificate, identity)
                    entry["state"] = "valid"
                except pki.CertificateExpired:
                    entry["state"] = "expired"
                except pki.CertificateError:
                    entry["state"] = "invalid"
                try:
                    info = pki.read_unverified(record["certificate"])
                    entry["certificate"] = info.to_public_dict()
                except pki.CertificateError:
                    pass
            identities.append(entry)
        return {
            "root": root.to_public_dict(),
            "validity_seconds": self.validity_seconds,
            "server_time": now.isoformat(),
            "identities": identities,
        }
