"""HKDF-SHA-256 (RFC 5869), built on this project's own HMAC."""

from .integrity import hmac_sha256


def hkdf_sha256(ikm: bytes, length: int, salt: bytes = b"", info: bytes = b"") -> bytes:
    """Derive `length` bytes of key material from the input keying material `ikm`."""
    if not 0 < length <= 255 * 32:
        raise ValueError("invalid HKDF output length")
    # Extract: concentrate the entropy of ikm into a fixed-size pseudorandom key.
    prk = hmac_sha256(salt or b"\x00" * 32, ikm)
    # Expand: T(i) = HMAC(PRK, T(i-1) || info || i), concatenated until long enough.
    output, block, counter = b"", b"", 1
    while len(output) < length:
        block = hmac_sha256(prk, block + info + bytes([counter]))
        output += block
        counter += 1
    return output[:length]


def derive_session_keys(master_secret: bytes, session_id: str) -> tuple[bytes, bytes, bytes]:
    """Split one master secret into independent (encryption, MAC, confirmation) keys."""
    okm = hkdf_sha256(
        master_secret,
        length=16 + 32 + 32,
        salt=session_id.encode(),
        info=b"cipherlink v1 session keys",
    )
    return okm[:16], okm[16:48], okm[48:]
