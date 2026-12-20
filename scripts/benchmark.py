"""Measure the cost of the from-scratch cryptography. Run: uv run python scripts/benchmark.py"""

import secrets
import statistics
import time

from cipherlink.crypto_core import aes, rsa
from cipherlink.crypto_core import authenticated_encryption as ae
from cipherlink.crypto_core.key_derivation import derive_session_keys
from cipherlink.crypto_core.sha256 import sha256
from cipherlink.pki import certificates as pki


def timed(label: str, function, repeat: int) -> None:
    samples = []
    for _ in range(repeat):
        start = time.perf_counter()
        function()
        samples.append((time.perf_counter() - start) * 1000)
    print(f"{label:<52} median {statistics.median(samples):9.3f} ms   (n={repeat})")


def main() -> None:
    print("Symmetric path (what every message costs)")
    enc_key, mac_key = secrets.token_bytes(16), secrets.token_bytes(32)
    short, kilobyte = b"Hello Martin, a typical short chat message.", secrets.token_bytes(1024)
    timed(
        "AES-128-CBC + HMAC-SHA-256 encrypt, 40-byte message",
        lambda: ae.encrypt(short, enc_key, mac_key),
        200,
    )
    sealed = ae.encrypt(short, enc_key, mac_key)
    timed(
        "verify MAC + decrypt, 40-byte message", lambda: ae.decrypt(*sealed, enc_key, mac_key), 200
    )
    timed(
        "AES-128-CBC + HMAC-SHA-256 encrypt, 1 KiB message",
        lambda: ae.encrypt(kilobyte, enc_key, mac_key),
        50,
    )
    timed("SHA-256 of 1 KiB", lambda: sha256(kilobyte), 100)
    timed("AES key expansion", lambda: aes.expand_key(enc_key), 200)
    timed("HKDF: derive session keys", lambda: derive_session_keys(b"m" * 32, "s" * 32), 100)

    print("\nPublic-key path (paid once per session / certificate)")
    start = time.perf_counter()
    key = rsa.generate_keypair()
    elapsed_ms = (time.perf_counter() - start) * 1000
    label = "RSA-2048 key generation (single run, varies a lot)"
    print(f"{label:<52} {elapsed_ms:9.0f} ms")
    wrapped = rsa.oaep_encrypt(key.public_key, b"k" * 32)
    signature = rsa.sign(key, b"message")
    timed(
        "RSA-OAEP encrypt (public operation)",
        lambda: rsa.oaep_encrypt(key.public_key, b"k" * 32),
        50,
    )
    timed("RSA-OAEP decrypt (private operation, CRT)", lambda: rsa.oaep_decrypt(key, wrapped), 20)
    timed("RSA sign", lambda: rsa.sign(key, b"message"), 20)
    timed("RSA verify", lambda: rsa.verify(key.public_key, b"message", signature), 50)

    print("\nCertificates")
    root = pki.create_root_certificate("Bench CA", key)
    cert = pki.issue_certificate("ahmad", key.public_key, root, key, 3600)
    csr = pki.create_csr("ahmad", key)
    timed("create CSR", lambda: pki.create_csr("ahmad", key), 20)
    timed("verify CSR", lambda: pki.verify_csr(csr), 50)
    timed(
        "issue certificate",
        lambda: pki.issue_certificate("ahmad", key.public_key, root, key, 3600),
        20,
    )
    timed(
        "fully verify a certificate (incl. trust anchor)",
        lambda: pki.verify_certificate(cert, root, "ahmad"),
        50,
    )


if __name__ == "__main__":
    main()
