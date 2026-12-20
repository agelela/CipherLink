"""SHA-256, HMAC and HKDF against published vectors, and Encrypt-then-MAC behaviour."""

import hashlib
import hmac

import pytest

from cipherlink.crypto_core import aes
from cipherlink.crypto_core import authenticated_encryption as ae
from cipherlink.crypto_core.integrity import constant_time_equal, hmac_sha256
from cipherlink.crypto_core.key_derivation import derive_session_keys, hkdf_sha256
from cipherlink.crypto_core.sha256 import sha256

h = bytes.fromhex


@pytest.mark.parametrize(
    "data,digest",
    [
        (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ],
)
def test_sha256_fips_vectors(data, digest):
    assert sha256(data) == h(digest)


def test_sha256_matches_hashlib_at_every_padding_boundary():
    for size in range(0, 200):
        data = bytes(range(256))[:size]
        assert sha256(data) == hashlib.sha256(data).digest()


@pytest.mark.parametrize(
    "key,data,mac",
    [
        (b"\x0b" * 20, b"Hi There",
         "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
        (b"Jefe", b"what do ya want for nothing?",
         "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        (b"\xaa" * 131, b"Test Using Larger Than Block-Size Key - Hash Key First",
         "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
    ],
)  # fmt: skip
def test_hmac_rfc4231_vectors(key, data, mac):
    assert hmac_sha256(key, data) == h(mac)


def test_hmac_matches_reference():
    assert hmac_sha256(b"k" * 40, b"m" * 300) == hmac.digest(b"k" * 40, b"m" * 300, "sha256")


def test_hkdf_rfc5869_case_1():
    okm = hkdf_sha256(b"\x0b" * 22, 42, salt=bytes(range(13)), info=bytes(range(0xF0, 0xFA)))
    assert okm == h(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )


def test_session_keys_are_deterministic_separate_and_session_bound():
    keys = derive_session_keys(b"m" * 32, "session-1")
    assert keys == derive_session_keys(b"m" * 32, "session-1")
    assert [len(k) for k in keys] == [16, 32, 32]
    assert keys[1] != keys[2] and keys[1][:16] != keys[0]
    assert keys != derive_session_keys(b"m" * 32, "session-2")


def test_constant_time_equal():
    assert constant_time_equal(b"abc", b"abc")
    assert not constant_time_equal(b"abc", b"abd")
    assert not constant_time_equal(b"abc", b"ab")


EK, MK = b"e" * 16, b"m" * 32


@pytest.fixture
def sealed():
    return ae.encrypt(b"transfer the files at noon", EK, MK, b"header")


def flip(data: bytes, index: int = 0) -> bytes:
    out = bytearray(data)
    out[index] ^= 1
    return bytes(out)


def test_valid_message_verifies(sealed):
    assert ae.decrypt(*sealed, EK, MK, b"header") == b"transfer the files at noon"


def test_modified_ciphertext_detected(sealed):
    iv, ct, tag = sealed
    with pytest.raises(ae.IntegrityError):
        ae.decrypt(iv, flip(ct), tag, EK, MK, b"header")


def test_modified_iv_detected(sealed):
    iv, ct, tag = sealed
    with pytest.raises(ae.IntegrityError):
        ae.decrypt(flip(iv), ct, tag, EK, MK, b"header")


def test_incorrect_mac_detected(sealed):
    iv, ct, tag = sealed
    with pytest.raises(ae.IntegrityError):
        ae.decrypt(iv, ct, flip(tag, -1), EK, MK, b"header")


def test_truncated_mac_detected(sealed):
    iv, ct, tag = sealed
    with pytest.raises(ae.IntegrityError):
        ae.decrypt(iv, ct, tag[:16], EK, MK, b"header")


def test_incorrect_authentication_key(sealed):
    with pytest.raises(ae.IntegrityError):
        ae.decrypt(*sealed, EK, b"x" * 32, b"header")


def test_modified_associated_data_detected(sealed):
    with pytest.raises(ae.IntegrityError):
        ae.decrypt(*sealed, EK, MK, b"Header")


def test_mac_is_checked_before_any_decryption(sealed, monkeypatch):
    def must_not_run(*args, **kwargs):
        raise AssertionError("AES decryption ran on unauthenticated data")

    monkeypatch.setattr(aes, "cbc_decrypt", must_not_run)
    iv, ct, tag = sealed
    with pytest.raises(ae.IntegrityError):
        ae.decrypt(iv, flip(ct), tag, EK, MK, b"header")
