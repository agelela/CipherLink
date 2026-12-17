"""Key establishment and encrypted messaging between two instances.

One session per direction. To send to B for the first time, A:
  1. fetches and verifies B's certificate,
  2. draws a random 32-byte master secret and encrypts it to B's certified key (RSA-OAEP),
  3. signs the whole handshake with A's private key and POSTs it to B.
B fetches and verifies A's certificate, checks the signature, decrypts the master secret
and answers with a signature plus an HMAC proving it recovered the same secret.
Both sides then derive the same AES and HMAC keys with HKDF.
"""

import base64
import binascii
import json
import secrets
import threading
import time
from dataclasses import dataclass, field

import httpx

from ..crypto_core import authenticated_encryption as ae
from ..crypto_core import rsa
from ..crypto_core.integrity import constant_time_equal, hmac_sha256
from ..crypto_core.key_derivation import derive_session_keys
from ..crypto_core.sha256 import sha256
from ..errors import AppError
from .identity import Activity, Identity, error_from_response

PROTOCOL_VERSION = 1
HANDSHAKE_MAX_CLOCK_DIFFERENCE = 60  # seconds
MAX_MESSAGE_CHARS = 10_000


def canonical(fields: dict) -> bytes:
    """One unambiguous byte encoding of a dict, so both sides sign and MAC the same bytes."""
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def unb64(text: str, name: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise AppError(400, "malformed_request", f"{name} is not valid base64") from None


def handshake_signed_bytes(handshake: dict) -> bytes:
    unsigned = {k: v for k, v in handshake.items() if k != "signature"}
    return b"securemsg-handshake-v1\n" + canonical(unsigned)


def accept_signed_bytes(handshake: dict) -> bytes:
    return b"securemsg-handshake-accept-v1\n" + sha256(handshake_signed_bytes(handshake))


def message_header(payload: dict) -> bytes:
    """The cleartext fields of a message. They are covered by the MAC as associated data."""
    return canonical(
        {k: payload[k] for k in ("version", "session_id", "sender", "recipient", "seq")}
    )


@dataclass
class Session:
    session_id: str
    peer: str
    enc_key: bytes = field(repr=False)
    mac_key: bytes = field(repr=False)
    expires_at: float  # unix time; never later than either certificate's expiry
    seq: int = 0  # outbound: last number sent. inbound: highest number accepted.
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def expired(self) -> bool:
        return time.time() >= self.expires_at


class Messenger:
    def __init__(self, identity: Identity, http, activity: Activity):
        self.identity = identity
        self.config = identity.config
        self.name = identity.name
        self.http = http
        self.activity = activity
        self._outbound: dict[str, Session] = {}  # peer -> session we initiated
        self._inbound: dict[str, Session] = {}  # session_id -> session a peer initiated
        self._seen_handshakes: dict[str, float] = {}  # session_id -> forget after
        self._state_lock = threading.Lock()
        self._send_locks: dict[str, threading.Lock] = {}
        self._history: list[dict] = []

    # --- sending -------------------------------------------------------------------------

    def send(self, peer: str, text: str) -> dict:
        if peer not in self.config.peers:
            raise AppError(404, "unknown_peer", f"'{peer}' is not a configured recipient")
        if len(text) > MAX_MESSAGE_CHARS:
            raise AppError(
                400, "message_too_long", f"messages are limited to {MAX_MESSAGE_CHARS} characters"
            )
        try:
            plaintext = text.encode("utf-8")
        except UnicodeEncodeError:
            raise AppError(
                400, "encryption_failed", "the message is not valid Unicode text"
            ) from None

        with self._state_lock:
            lock = self._send_locks.setdefault(peer, threading.Lock())
        with lock:  # keeps sequence numbers in order when two sends race
            if peer not in self.config.peers:
                raise AppError(404, "unknown_peer", f"'{peer}' is not a configured recipient")
            self.identity.ensure_certificate()
            with self._state_lock:
                session = self._outbound.get(peer)
            reused = session is not None and not session.expired
            if not reused:
                session = self._handshake(peer)
            try:
                return self._transmit(peer, session, text, plaintext)
            except _SessionGone:
                # The peer restarted or expired the session: authenticate again, once.
                self.activity.add(f"'{peer}' no longer has our session: new handshake", "warn")
                with self._state_lock:
                    self._outbound.pop(peer, None)
                if not reused:
                    raise AppError(
                        502, "key_exchange_failed", f"'{peer}' dropped a new session"
                    ) from None
            session = self._handshake(peer)
            try:
                return self._transmit(peer, session, text, plaintext)
            except _SessionGone:
                raise AppError(
                    502, "key_exchange_failed", f"'{peer}' dropped a new session"
                ) from None

    def _post(self, peer: str, path: str, body: dict):
        try:
            return self.http.request("POST", self.config.peers[peer] + path, json=body)
        except httpx.HTTPError:
            self.activity.add(f"'{peer}' cannot be reached", "error")
            raise AppError(503, "peer_unavailable", f"'{peer}' is unavailable") from None

    def _handshake(self, peer: str) -> Session:
        own = self.identity.ensure_certificate()
        peer_cert = self.identity.fetch_peer_certificate(peer)

        session_id = secrets.token_hex(16)
        master_secret = secrets.token_bytes(32)
        wrapped = rsa.oaep_encrypt(peer_cert.public_key, master_secret, label=session_id.encode())
        handshake = {
            "version": PROTOCOL_VERSION,
            "session_id": session_id,
            "sender": self.name,
            "recipient": peer,
            "timestamp": int(time.time()),
            "sender_fingerprint": own.fingerprint,
            "recipient_fingerprint": peer_cert.fingerprint,
            "encrypted_key": b64(wrapped),
        }
        handshake["signature"] = b64(rsa.sign(self.identity.key, handshake_signed_bytes(handshake)))
        self.activity.add(
            f"Generated a session key, encrypted it to '{peer}' with RSA-OAEP, signed the handshake"
        )

        response = self._post(peer, "/handshake", handshake)
        if response.status_code != 201:
            code, message = error_from_response(response)
            self.activity.add(f"'{peer}' refused the handshake: {message}", "error")
            raise AppError(
                502, "key_exchange_failed", f"'{peer}' refused the handshake ({code}): {message}"
            )

        enc_key, mac_key, confirm_key = derive_session_keys(master_secret, session_id)
        try:
            answer = response.json()
            signature = unb64(answer["signature"], "signature")
            confirmation = unb64(answer["confirmation"], "confirmation")
        except (ValueError, KeyError, TypeError, AppError):
            raise AppError(
                502, "key_exchange_failed", f"'{peer}' sent an unreadable answer"
            ) from None
        transcript = accept_signed_bytes(handshake)
        if not rsa.verify(peer_cert.public_key, transcript, signature):
            self.activity.add(f"Handshake answer is not signed by '{peer}'. Aborting.", "error")
            raise AppError(502, "key_exchange_failed", f"the answer was not signed by '{peer}'")
        if not constant_time_equal(confirmation, hmac_sha256(confirm_key, transcript)):
            self.activity.add(f"'{peer}' did not derive the same key. Aborting.", "error")
            raise AppError(502, "key_mismatch", f"'{peer}' did not derive the same session key")

        expires_at = min(
            time.time() + self.config.session_lifetime,
            own.not_after.timestamp(),
            peer_cert.not_after.timestamp(),
        )
        session = Session(session_id, peer, enc_key, mac_key, expires_at)
        with self._state_lock:
            self._outbound[peer] = session
        self.activity.add(f"Secure session {session_id[:8]}… established with '{peer}'", "ok")
        return session

    def _transmit(self, peer: str, session: Session, text: str, plaintext: bytes) -> dict:
        payload = {
            "version": PROTOCOL_VERSION,
            "session_id": session.session_id,
            "sender": self.name,
            "recipient": peer,
            "seq": session.seq + 1,
        }
        iv, ciphertext, tag = ae.encrypt(
            plaintext, session.enc_key, session.mac_key, message_header(payload)
        )
        payload |= {"iv": b64(iv), "ciphertext": b64(ciphertext), "tag": b64(tag)}
        session.seq += 1
        self.activity.add(
            f"Encrypted message #{session.seq} with AES-128-CBC and added HMAC-SHA-256"
        )

        response = self._post(peer, "/messages", payload)
        if response.status_code != 201:
            code, message = error_from_response(response)
            if code in ("unknown_session", "session_expired"):
                raise _SessionGone
            self.activity.add(f"'{peer}' rejected the message: {message}", "error")
            raise AppError(
                502, "delivery_failed", f"'{peer}' rejected the message ({code}): {message}"
            )
        self.activity.add(f"Message delivered to '{peer}' over HTTP POST", "ok")
        return self._record("sent", peer, text, payload)

    def end_session(self, peer: str) -> None:
        with self._state_lock:
            removed = self._outbound.pop(peer, None) is not None
        if removed:
            self.activity.add(f"Session with '{peer}' closed; the next message will re-verify")

    def forget_peer(self, peer: str) -> None:
        """Drop all local session state when a peer is removed or its endpoint changes."""
        with self._state_lock:
            outbound_removed = self._outbound.pop(peer, None) is not None
            inbound_ids = [
                session_id
                for session_id, session in self._inbound.items()
                if session.peer == peer
            ]
            for session_id in inbound_ids:
                self._inbound.pop(session_id, None)
        if outbound_removed or inbound_ids:
            self.activity.add(
                f"Session state with '{peer}' cleared because its identity changed", "warn"
            )

    def sessions(self) -> dict[str, float]:
        with self._state_lock:
            return {
                peer: session.expires_at
                for peer, session in self._outbound.items()
                if not session.expired
            }

    # --- receiving -----------------------------------------------------------------------

    def accept_handshake(self, handshake: dict) -> dict:
        sender, session_id = handshake["sender"], handshake["session_id"]
        self.activity.add(f"Incoming handshake claiming to be from '{sender}'")
        if handshake["recipient"] != self.name:
            raise AppError(400, "wrong_recipient", "this handshake is addressed to someone else")
        if abs(time.time() - handshake["timestamp"]) > HANDSHAKE_MAX_CLOCK_DIFFERENCE:
            raise AppError(
                401, "stale_handshake", "handshake timestamp is outside the allowed window"
            )
        wrapped = unb64(handshake["encrypted_key"], "encrypted_key")
        signature = unb64(handshake["signature"], "signature")

        own = self.identity.ensure_certificate()
        try:
            sender_cert = self.identity.fetch_peer_certificate(sender)
        except AppError as exc:
            if exc.code == "certificate_not_found":
                raise AppError(401, "certificate_not_found", exc.message) from None
            raise

        if sender not in self.config.peers:
            raise AppError(401, "unknown_peer", "sender is not a configured identity")

        if handshake["sender_fingerprint"] != sender_cert.fingerprint:
            raise AppError(
                401, "certificate_mismatch", "sender's certificate is not the one on file at the CA"
            )
        if not rsa.verify(sender_cert.public_key, handshake_signed_bytes(handshake), signature):
            self.activity.add(f"Handshake signature is NOT from '{sender}'. Rejected.", "error")
            raise AppError(
                401, "invalid_handshake_signature", "handshake signature verification failed"
            )
        self.activity.add(f"Handshake signature verified against '{sender}'s certified key", "ok")
        if handshake["recipient_fingerprint"] != own.fingerprint:
            raise AppError(
                409, "key_mismatch", "the handshake was made for a different certificate of ours"
            )

        with self._state_lock:
            now = time.time()
            self._seen_handshakes = {s: t for s, t in self._seen_handshakes.items() if t > now}
            self._inbound = {s: v for s, v in self._inbound.items() if not v.expired}
            if session_id in self._seen_handshakes:
                raise AppError(409, "replay_detected", "this handshake was already processed")
            self._seen_handshakes[session_id] = now + 2 * HANDSHAKE_MAX_CLOCK_DIFFERENCE

        try:
            master_secret = rsa.oaep_decrypt(self.identity.key, wrapped, label=session_id.encode())
        except rsa.RSAError:
            raise AppError(400, "key_mismatch", "the session key could not be decrypted") from None
        if len(master_secret) != 32:
            raise AppError(400, "invalid_key_exchange", "the session key has the wrong length")

        enc_key, mac_key, confirm_key = derive_session_keys(master_secret, session_id)
        expires_at = min(
            time.time() + self.config.session_lifetime,
            own.not_after.timestamp(),
            sender_cert.not_after.timestamp(),
        )
        with self._state_lock:
            self._inbound[session_id] = Session(session_id, sender, enc_key, mac_key, expires_at)
        self.activity.add(
            f"Decrypted the session key; session {session_id[:8]}… open with '{sender}'", "ok"
        )

        transcript = accept_signed_bytes(handshake)
        return {
            "session_id": session_id,
            "confirmation": b64(hmac_sha256(confirm_key, transcript)),
            "signature": b64(rsa.sign(self.identity.key, transcript)),
        }

    def accept_message(self, payload: dict) -> dict:
        with self._state_lock:
            session = self._inbound.get(payload["session_id"])
        if session is None:
            raise AppError(409, "unknown_session", "no such session; a new handshake is required")
        if session.expired:
            raise AppError(
                409, "session_expired", "the session has expired; a new handshake is required"
            )
        if payload["sender"] != session.peer or payload["recipient"] != self.name:
            raise AppError(
                401, "session_mismatch", "sender or recipient does not match the session"
            )
        if payload["sender"] not in self.config.peers:
            raise AppError(401, "unknown_peer", "sender is not a configured identity")
        iv = unb64(payload["iv"], "iv")
        ciphertext = unb64(payload["ciphertext"], "ciphertext")
        tag = unb64(payload["tag"], "tag")

        with session.lock:
            try:
                plaintext = ae.decrypt(
                    iv, ciphertext, tag, session.enc_key, session.mac_key, message_header(payload)
                )
            except ae.IntegrityError:
                self.activity.add(
                    f"Message from '{session.peer}' FAILED its integrity check. Not decrypted.",
                    "error",
                )
                raise AppError(401, "integrity_failure", "message authentication failed") from None
            except ValueError:
                raise AppError(
                    400, "decryption_failed", "the message could not be decrypted"
                ) from None
            # Checked only after the MAC, so a forged number cannot advance the counter.
            if payload["seq"] <= session.seq:
                self.activity.add(
                    f"Replayed message #{payload['seq']} from '{session.peer}' rejected", "error"
                )
                raise AppError(409, "replay_detected", "this message was already received")
            try:
                text = plaintext.decode("utf-8")
            except UnicodeDecodeError:
                raise AppError(
                    400, "decryption_failed", "the message is not valid UTF-8 text"
                ) from None
            session.seq = payload["seq"]

        self.activity.add(
            f"Message #{payload['seq']} from '{session.peer}': MAC verified, decrypted", "ok"
        )
        self._record("received", session.peer, text, payload)
        return {"status": "delivered", "seq": payload["seq"]}

    # --- history for the GUI -------------------------------------------------------------

    def _record(self, direction: str, peer: str, text: str, wire: dict) -> dict:
        with self._state_lock:
            entry = {
                "id": len(self._history) + 1,
                "direction": direction,
                "peer": peer,
                "text": text,
                "time": time.time(),
                "wire": wire,
            }
            self._history.append(entry)
            return entry

    def history(self) -> list[dict]:
        with self._state_lock:
            return list(self._history)


class _SessionGone(Exception):
    pass
