"""Number theory used by RSA: gcd, modular inverse, modular exponentiation, primes."""

import secrets


def gcd(a: int, b: int) -> int:
    """Greatest common divisor (Euclid: gcd(a, b) = gcd(b, a mod b))."""
    a, b = abs(a), abs(b)
    while b:
        a, b = b, a % b
    return a


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Return (g, x, y) such that a*x + b*y = g = gcd(a, b)."""
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
        old_y, y = y, old_y - q * y
    return old_r, old_x, old_y


def mod_inverse(a: int, m: int) -> int:
    """Return x with a*x = 1 (mod m). It exists only when gcd(a, m) = 1."""
    if m <= 1:
        raise ValueError("modulus must be greater than 1")
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError("value has no inverse for this modulus")
    return x % m


def mod_exp(base: int, exponent: int, modulus: int) -> int:
    """Compute base**exponent mod modulus by square-and-multiply.

    Walk over the bits of the exponent from least to most significant. `base` is
    squared at every step, and multiplied into the result when the bit is 1. This
    takes O(log exponent) multiplications and never builds the huge full power.
    Python's three-argument pow() is deliberately not used.
    """
    if modulus <= 0:
        raise ValueError("modulus must be positive")
    if exponent < 0:
        raise ValueError("exponent must not be negative")
    result = 1 % modulus
    base %= modulus
    while exponent:
        if exponent & 1:
            result = (result * base) % modulus
        exponent >>= 1
        if exponent:
            base = (base * base) % modulus
    return result


def _sieve(limit: int) -> list[int]:
    is_prime = [True] * limit
    is_prime[0:2] = [False, False]
    for i in range(2, int(limit**0.5) + 1):
        if is_prime[i]:
            for j in range(i * i, limit, i):
                is_prime[j] = False
    return [i for i, p in enumerate(is_prime) if p]


SMALL_PRIMES = _sieve(5000)


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin primality test.

    Write n-1 = 2^s * d with d odd. For a prime n and any base a, either a^d = 1 or
    a^(2^i * d) = -1 (mod n) for some i < s. A composite passes one random round with
    probability at most 1/4, so 40 rounds give an error bound of 4^-40.
    """
    if n < 2:
        return False
    for p in SMALL_PRIMES:  # cheap trial division removes most candidates
        if n == p:
            return True
        if n % p == 0:
            return False

    s, d = 0, n - 1
    while d % 2 == 0:
        s += 1
        d //= 2

    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = mod_exp(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False  # a is a witness that n is composite
    return True


def generate_prime(bits: int) -> int:
    """Return a random probable prime of exactly `bits` bits."""
    if bits < 16:
        raise ValueError("prime size too small")
    while True:
        candidate = secrets.randbits(bits)
        # Top two bits set: the product of two such primes has exactly 2*bits bits.
        # Lowest bit set: the candidate is odd.
        candidate |= (0b11 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate
