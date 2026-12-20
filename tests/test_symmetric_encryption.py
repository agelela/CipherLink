"""AES-128 against FIPS 197 and NIST SP 800-38A, plus padding and IV behaviour."""

import secrets

import pytest

from cipherlink.crypto_core import aes, padding
from cipherlink.crypto_core import authenticated_encryption as ae

h = bytes.fromhex


def test_sbox_known_values():
    assert aes.SBOX[0x00] == 0x63
    assert aes.SBOX[0x53] == 0xED  # worked example in FIPS 197
    assert aes.SBOX[0xFF] == 0x16
    assert sorted(aes.SBOX) == list(range(256))


def test_gf_multiplication():
    assert aes.gf_mul(0x57, 0x83) == 0xC1  # FIPS 197 section 4.2
    assert aes.gf_mul(0x57, 0x13) == 0xFE


def test_key_expansion_fips_appendix_a():
    keys = aes.expand_key(h("2b7e151628aed2a6abf7158809cf4f3c"))
    assert len(keys) == 11
    assert keys[1] == h("a0fafe1788542cb123a339392a6c7605")
    assert keys[10] == h("d014f9a8c9ee2589e13f0cc8b6630ca6")


# Intermediate values of round 1 from FIPS 197 Appendix B.
START = list(h("193de3bea0f4e22b9ac68d2ae9f84808"))
AFTER_SUB = list(h("d42711aee0bf98f1b8b45de51e415230"))
AFTER_SHIFT = list(h("d4bf5d30e0b452aeb84111f11e2798e5"))
AFTER_MIX = list(h("046681e5e0cb199a48f8d37a2806264c"))
AFTER_KEY = list(h("a49c7ff2689f352b6b5bea43026a5049"))
ROUND_KEY_1 = h("a0fafe1788542cb123a339392a6c7605")


def test_sub_bytes():
    assert aes.sub_bytes(START) == AFTER_SUB
    assert aes.inv_sub_bytes(AFTER_SUB) == START


def test_shift_rows():
    assert aes.shift_rows(AFTER_SUB) == AFTER_SHIFT
    assert aes.inv_shift_rows(AFTER_SHIFT) == AFTER_SUB


def test_mix_columns():
    assert aes.mix_columns(AFTER_SHIFT) == AFTER_MIX
    assert aes.inv_mix_columns(AFTER_MIX) == AFTER_SHIFT


def test_add_round_key():
    assert aes.add_round_key(AFTER_MIX, ROUND_KEY_1) == AFTER_KEY


@pytest.mark.parametrize(
    "key,plain,cipher",
    [
        (
            "2b7e151628aed2a6abf7158809cf4f3c",
            "3243f6a8885a308d313198a2e0370734",
            "3925841d02dc09fbdc118597196a0b32",
        ),
        (
            "000102030405060708090a0b0c0d0e0f",
            "00112233445566778899aabbccddeeff",
            "69c4e0d86a7b0430d8cdb78070b4c55a",
        ),
    ],
)
def test_fips_197_vectors(key, plain, cipher):
    keys = aes.expand_key(h(key))
    assert aes.encrypt_block(h(plain), keys) == h(cipher)
    assert aes.decrypt_block(h(cipher), keys) == h(plain)


def test_nist_sp800_38a_cbc_vectors():
    key, iv = h("2b7e151628aed2a6abf7158809cf4f3c"), h("000102030405060708090a0b0c0d0e0f")
    plain = h(
        "6bc1bee22e409f96e93d7e117393172a" "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef" "f69f2445df4f9b17ad2b417be66c3710"
    )  # fmt: skip
    cipher = h(
        "7649abac8119b246cee98e9b12e9197d" "5086cb9b507219ee95db113a917678b2"
        "73bed6b8e3c1743b7116e69e22229516" "3ff1caa1681fac09120eca307586e1a7"
    )  # fmt: skip
    assert aes.cbc_encrypt(plain, key, iv) == cipher
    assert aes.cbc_decrypt(cipher, key, iv) == plain


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 31, 32, 100])
def test_padding_roundtrip(size):
    data = secrets.token_bytes(size)
    padded = padding.pad(data)
    assert len(padded) % 16 == 0 and len(padded) > size
    assert padding.unpad(padded) == data


@pytest.mark.parametrize(
    "bad", [b"", b"short", b"a" * 15 + b"\x00", b"a" * 15 + b"\x11", b"a" * 14 + b"\x03\x02"]
)
def test_invalid_padding(bad):
    with pytest.raises(padding.PaddingError):
        padding.unpad(bad)


@pytest.mark.parametrize(
    "message", [b"", b"hi", b"exactly 16 bytes", "مرحبا 👋".encode(), b"long " * 2000]
)
def test_message_roundtrip(message):
    ek, mk = secrets.token_bytes(16), secrets.token_bytes(32)
    assert ae.decrypt(*ae.encrypt(message, ek, mk), ek, mk) == message


def test_fresh_iv_every_time():
    ek, mk = secrets.token_bytes(16), secrets.token_bytes(32)
    first, second = ae.encrypt(b"same message", ek, mk), ae.encrypt(b"same message", ek, mk)
    assert first[0] != second[0] and first[1] != second[1]


def test_wrong_encryption_key_does_not_recover_plaintext():
    key, iv = secrets.token_bytes(16), secrets.token_bytes(16)
    ct = aes.cbc_encrypt(b"A" * 32, key, iv)
    assert aes.cbc_decrypt(ct, secrets.token_bytes(16), iv) != b"A" * 32


@pytest.mark.parametrize("ct", [b"", b"x", b"x" * 17])
def test_malformed_ciphertext(ct):
    with pytest.raises(ValueError):
        aes.cbc_decrypt(ct, b"k" * 16, b"i" * 16)


@pytest.mark.parametrize("key", [b"", b"k" * 15, b"k" * 32])
def test_wrong_key_length(key):
    with pytest.raises(ValueError):
        aes.expand_key(key)
