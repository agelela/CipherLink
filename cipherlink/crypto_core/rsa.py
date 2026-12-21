import secrets
from dataclasses import dataclass, field

from .integrity import constant_time_equal
from .mathematical_operations import gcd, generate_prime, mod_exp, mod_inverse
from .sha256 import sha256

DEFAULT_KEY_BITS = 2048
PUBLIC_EXPONENT = 65537
HASH_LEN = 32


class RSAError(ValueError):
    pass


@dataclass(frozen=True)
class PublicKey:
    n: int
    e: int

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8


@dataclass(frozen=True)
class PrivateKey:
    n: int
    e: int
    d: int = field(repr=False)
    p: int = field(repr=False)
    q: int = field(repr=False)

    @property
    def public_key(self) -> PublicKey:
        return PublicKey(self.n, self.e)

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8


def generate_keypair(bits: int = DEFAULT_KEY_BITS) -> PrivateKey:
    if bits < 1024 or bits % 2:
        raise RSAError("key size must be an even number of bits, at least 1024")
    e = PUBLIC_EXPONENT
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits // 2)
        if abs(p - q).bit_length() < bits // 2 - 100:
            continue
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) != 1:
            continue
        if p < q:
            p, q = q, p
        return PrivateKey(n=p * q, e=e, d=mod_inverse(e, phi), p=p, q=q)


def public_operation(key: PublicKey, m: int) -> int:
    if not 0 <= m < key.n:
        raise RSAError("value out of range for this key")
    return mod_exp(m, key.e, key.n)


def private_operation(key: PrivateKey, c: int) -> int:
    if not 0 <= c < key.n:
        raise RSAError("value out of range for this key")
    while True:
        r = 2 + secrets.randbelow(key.n - 3)
        if gcd(r, key.n) == 1:
            break
    blinded = (c * mod_exp(r, key.e, key.n)) % key.n

    m1 = mod_exp(blinded, key.d % (key.p - 1), key.p)
    m2 = mod_exp(blinded, key.d % (key.q - 1), key.q)
    h = (mod_inverse(key.q, key.p) * (m1 - m2)) % key.p
    m = ((m2 + h * key.q) * mod_inverse(r, key.n)) % key.n

    if mod_exp(m, key.e, key.n) != c:
        raise RSAError("private-key operation failed its consistency check")
    return m


def _mgf1(seed: bytes, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += sha256(seed + counter.to_bytes(4, "big"))
        counter += 1
    return out[:length]


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def oaep_encrypt(key: PublicKey, message: bytes, label: bytes = b"") -> bytes:
    k = key.size_bytes
    if len(message) > k - 2 * HASH_LEN - 2:
        raise RSAError("message too long for RSA-OAEP with this key")
    db = sha256(label) + b"\x00" * (k - len(message) - 2 * HASH_LEN - 2) + b"\x01" + message
    seed = secrets.token_bytes(HASH_LEN)
    masked_db = _xor(db, _mgf1(seed, len(db)))
    masked_seed = _xor(seed, _mgf1(masked_db, HASH_LEN))
    em = b"\x00" + masked_seed + masked_db
    return public_operation(key, int.from_bytes(em, "big")).to_bytes(k, "big")


def oaep_decrypt(key: PrivateKey, ciphertext: bytes, label: bytes = b"") -> bytes:
    k = key.size_bytes
    error = RSAError("RSA decryption failed")
    if len(ciphertext) != k or k < 2 * HASH_LEN + 2:
        raise error
    c = int.from_bytes(ciphertext, "big")
    if c >= key.n:
        raise error
    em = private_operation(key, c).to_bytes(k, "big")
    masked_seed, masked_db = em[1 : 1 + HASH_LEN], em[1 + HASH_LEN :]
    seed = _xor(masked_seed, _mgf1(masked_db, HASH_LEN))
    db = _xor(masked_db, _mgf1(seed, len(masked_db)))
    rest = db[HASH_LEN:].lstrip(b"\x00")
    label_ok = constant_time_equal(db[:HASH_LEN], sha256(label))
    if em[0] != 0 or not label_ok or not rest.startswith(b"\x01"):
        raise error
    return rest[1:]


_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def _signature_encoding(message: bytes, k: int) -> bytes:
    t = _SHA256_DIGEST_INFO + sha256(message)
    if k < len(t) + 11:
        raise RSAError("key too small for this signature scheme")
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def sign(key: PrivateKey, message: bytes) -> bytes:
    k = key.size_bytes
    em = _signature_encoding(message, k)
    return private_operation(key, int.from_bytes(em, "big")).to_bytes(k, "big")


def verify(key: PublicKey, message: bytes, signature: bytes) -> bool:
    k = key.size_bytes
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= key.n:
        return False
    try:
        expected = _signature_encoding(message, k)
    except RSAError:
        return False
    return constant_time_equal(public_operation(key, s).to_bytes(k, "big"), expected)
