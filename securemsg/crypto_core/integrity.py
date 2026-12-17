"""HMAC-SHA-256 (RFC 2104), built on this project's own SHA-256."""

from .sha256 import sha256

BLOCK_SIZE = 64


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """HMAC(K, m) = H((K xor opad) || H((K xor ipad) || m))."""
    if len(key) > BLOCK_SIZE:
        key = sha256(key)
    key = key.ljust(BLOCK_SIZE, b"\x00")
    inner = sha256(bytes(k ^ 0x36 for k in key) + message)
    return sha256(bytes(k ^ 0x5C for k in key) + inner)


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """Compare two byte strings without stopping at the first difference.

    A naive `==` returns sooner the earlier the mismatch is, which can let an
    attacker guess a valid MAC one byte at a time by measuring response times.
    """
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b, strict=True):
        diff |= x ^ y
    return diff == 0
