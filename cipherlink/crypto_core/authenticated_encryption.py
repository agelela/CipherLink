import secrets

from . import aes, padding
from .integrity import constant_time_equal, hmac_sha256


class IntegrityError(Exception):
    pass


def _mac_input(associated_data: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    return len(associated_data).to_bytes(8, "big") + associated_data + iv + ciphertext


def encrypt(
    plaintext: bytes, enc_key: bytes, mac_key: bytes, associated_data: bytes = b""
) -> tuple[bytes, bytes, bytes]:
    iv = secrets.token_bytes(aes.BLOCK_SIZE)
    ciphertext = aes.cbc_encrypt(padding.pad(plaintext), enc_key, iv)
    tag = hmac_sha256(mac_key, _mac_input(associated_data, iv, ciphertext))
    return iv, ciphertext, tag


def decrypt(
    iv: bytes,
    ciphertext: bytes,
    tag: bytes,
    enc_key: bytes,
    mac_key: bytes,
    associated_data: bytes = b"",
) -> bytes:
    expected = hmac_sha256(mac_key, _mac_input(associated_data, iv, ciphertext))
    if not constant_time_equal(expected, tag):
        raise IntegrityError("message authentication failed")
    return padding.unpad(aes.cbc_decrypt(ciphertext, enc_key, iv))
