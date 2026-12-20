"""RSA and number theory. The `cryptography` library is used only as an independent reference."""

import math

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding as ref_padding
from cryptography.hazmat.primitives.asymmetric import rsa as ref_rsa

from cipherlink.crypto_core import mathematical_operations as mo
from cipherlink.crypto_core import rsa

OAEP = ref_padding.OAEP(ref_padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)


def reference_private(key: rsa.PrivateKey):
    return ref_rsa.RSAPrivateNumbers(
        p=key.p,
        q=key.q,
        d=key.d,
        dmp1=key.d % (key.p - 1),
        dmq1=key.d % (key.q - 1),
        iqmp=mo.mod_inverse(key.q, key.p),
        public_numbers=ref_rsa.RSAPublicNumbers(key.e, key.n),
    ).private_key()


@pytest.mark.parametrize("a,b", [(0, 5), (48, 18), (17, 31), (2**200, 6**90), (-12, 18)])
def test_gcd(a, b):
    assert mo.gcd(a, b) == math.gcd(a, b)


@pytest.mark.parametrize("a,m", [(3, 11), (10, 17), (65537, 2**127 - 1), (123456789, 10**9 + 7)])
def test_mod_inverse(a, m):
    assert a * mo.mod_inverse(a, m) % m == 1


def test_mod_inverse_that_does_not_exist():
    with pytest.raises(ValueError):
        mo.mod_inverse(6, 9)


@pytest.mark.parametrize(
    "b,e,m", [(2, 0, 7), (0, 0, 1), (5, 1, 3), (7, 560, 561), (3**100, 2**300 + 7, 10**80 + 9)]
)
def test_mod_exp(b, e, m):
    assert mo.mod_exp(b, e, m) == pow(b, e, m)


def test_mod_exp_rejects_bad_input():
    with pytest.raises(ValueError):
        mo.mod_exp(2, -1, 7)
    with pytest.raises(ValueError):
        mo.mod_exp(2, 3, 0)


@pytest.mark.parametrize("n", [2, 3, 97, 7919, 2**61 - 1, 2**127 - 1, 2**521 - 1])
def test_primes_accepted(n):
    assert mo.is_probable_prime(n)


@pytest.mark.parametrize("n", [-7, 0, 1, 4, 561, 41041, 825265, (2**61 - 1) * (2**89 - 1)])
def test_composites_rejected(n):  # 561, 41041 and 825265 are Carmichael numbers
    assert not mo.is_probable_prime(n)


def test_generate_prime_has_exact_size():
    p = mo.generate_prime(256)
    assert p.bit_length() == 256 and mo.is_probable_prime(p)


def test_keypair_is_mathematically_consistent(rsa_key):
    k = rsa_key
    assert k.n.bit_length() == 2048
    assert k.p * k.q == k.n and k.p != k.q
    assert k.e * k.d % ((k.p - 1) * (k.q - 1)) == 1


@pytest.mark.parametrize("bits", [0, 512, 2049])
def test_keygen_rejects_bad_sizes(bits):
    with pytest.raises(rsa.RSAError):
        rsa.generate_keypair(bits)


@pytest.mark.parametrize("m", [0, 1, 2, 123456789])
def test_raw_roundtrip(rsa_key, m):
    assert rsa.private_operation(rsa_key, rsa.public_operation(rsa_key.public_key, m)) == m


def test_crt_matches_direct_exponentiation(rsa_key):
    c = rsa_key.n - 12345
    assert rsa.private_operation(rsa_key, c) == pow(c, rsa_key.d, rsa_key.n)


@pytest.mark.parametrize("offset", [-1, "n"])
def test_raw_operations_reject_out_of_range(rsa_key, offset):
    value = rsa_key.n if offset == "n" else offset
    with pytest.raises(rsa.RSAError):
        rsa.public_operation(rsa_key.public_key, value)
    with pytest.raises(rsa.RSAError):
        rsa.private_operation(rsa_key, value)


@pytest.mark.parametrize("message", [b"", b"\x00", b"\x00\x01", bytes(range(32)), b"x" * 190])
def test_oaep_roundtrip(rsa_key, message):
    assert rsa.oaep_decrypt(rsa_key, rsa.oaep_encrypt(rsa_key.public_key, message)) == message


def test_oaep_is_randomised(rsa_key):
    pub = rsa_key.public_key
    assert rsa.oaep_encrypt(pub, b"same") != rsa.oaep_encrypt(pub, b"same")


def test_oaep_message_too_long(rsa_key):
    with pytest.raises(rsa.RSAError):
        rsa.oaep_encrypt(rsa_key.public_key, b"x" * 191)


def test_oaep_wrong_key(rsa_key, other_rsa_key):
    with pytest.raises(rsa.RSAError):
        rsa.oaep_decrypt(other_rsa_key, rsa.oaep_encrypt(rsa_key.public_key, b"secret"))


def test_oaep_wrong_label(rsa_key):
    ct = rsa.oaep_encrypt(rsa_key.public_key, b"secret", label=b"one")
    with pytest.raises(rsa.RSAError):
        rsa.oaep_decrypt(rsa_key, ct, label=b"two")


def test_oaep_tampered(rsa_key):
    ct = bytearray(rsa.oaep_encrypt(rsa_key.public_key, b"secret"))
    ct[100] ^= 1
    with pytest.raises(rsa.RSAError):
        rsa.oaep_decrypt(rsa_key, bytes(ct))


@pytest.mark.parametrize("ct", [b"", b"short", b"\xff" * 256, b"\x00" * 257])
def test_oaep_malformed(rsa_key, ct):
    with pytest.raises(rsa.RSAError):
        rsa.oaep_decrypt(rsa_key, ct)


def test_our_oaep_decrypted_by_reference(rsa_key):
    ct = rsa.oaep_encrypt(rsa_key.public_key, b"interop")
    assert reference_private(rsa_key).decrypt(ct, OAEP) == b"interop"


def test_reference_oaep_decrypted_by_us(rsa_key):
    ct = reference_private(rsa_key).public_key().encrypt(b"interop", OAEP)
    assert rsa.oaep_decrypt(rsa_key, ct) == b"interop"


@pytest.mark.parametrize("message", [b"", b"hello", b"a" * 5000])
def test_signature_is_identical_to_reference(rsa_key, message):
    # PKCS#1 v1.5 signatures are deterministic, so the bytes must match exactly.
    expected = reference_private(rsa_key).sign(message, ref_padding.PKCS1v15(), hashes.SHA256())
    assert rsa.sign(rsa_key, message) == expected


def test_signature_verifies(rsa_key):
    assert rsa.verify(rsa_key.public_key, b"msg", rsa.sign(rsa_key, b"msg"))


def test_signature_rejects_modified_message(rsa_key):
    assert not rsa.verify(rsa_key.public_key, b"msG", rsa.sign(rsa_key, b"msg"))


def test_signature_rejects_wrong_key(rsa_key, other_rsa_key):
    assert not rsa.verify(other_rsa_key.public_key, b"msg", rsa.sign(rsa_key, b"msg"))


@pytest.mark.parametrize("signature", [b"", b"\x00" * 256, b"\xff" * 256, b"\x01" * 255])
def test_signature_rejects_garbage(rsa_key, signature):
    assert not rsa.verify(rsa_key.public_key, b"msg", signature)


def test_private_values_are_not_in_repr(rsa_key):
    text = repr(rsa_key)
    assert str(rsa_key.d) not in text and str(rsa_key.p) not in text and str(rsa_key.q) not in text
