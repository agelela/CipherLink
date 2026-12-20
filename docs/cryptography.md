# Cryptography

This document explains every algorithm implemented in `cipherlink/crypto_core/`, with the
mathematics, the decisions behind each one, and how it is tested. It is written for someone
preparing to explain the code in a project review.

**Honesty note.** What is custom: everything listed below. What is borrowed: Python's built-in
big integers (`int`) and the `secrets` module (the operating system's random source). Python's
`pow(a, b, m)` is deliberately *not* used for RSA; `tests/test_from_scratch.py` enforces that.

| Layer | Algorithm | File |
|---|---|---|
| Number theory | gcd, extended Euclid, modular inverse, square-and-multiply, Miller-Rabin | `mathematical_operations.py` |
| Public key | RSA-2048: key generation, OAEP encryption, PKCS#1 v1.5 + SHA-256 signatures | `rsa.py` |
| Hash | SHA-256 | `sha256.py` |
| MAC | HMAC-SHA-256 | `integrity.py` |
| Key derivation | HKDF-SHA-256 | `key_derivation.py` |
| Block cipher | AES-128, CBC mode | `aes.py` |
| Padding | PKCS#7 | `padding.py` |
| Composition | Encrypt-then-MAC | `authenticated_encryption.py` |

---

## 1. Number theory (`mathematical_operations.py`)

**Euclid's algorithm.** `gcd(a, b) = gcd(b, a mod b)` until `b = 0`.

**Extended Euclid** also finds `x, y` with `a·x + b·y = gcd(a, b)`. When `gcd(a, m) = 1`, then
`a·x ≡ 1 (mod m)`, so `x` is the **modular inverse** `a⁻¹ mod m`. This is how RSA computes the
private exponent `d = e⁻¹ mod φ(n)`.

**Square-and-multiply.** To compute `bᵉ mod m`, write `e` in binary. Walk its bits from the
lowest: if the bit is 1, multiply the result by the current base; every step, square the base. All
products are reduced mod `m` immediately, so numbers never exceed `m²`. For a 2048-bit exponent
that is about 2048 squarings instead of a number with 10⁶⁰⁰ digits.

**Miller-Rabin.** For odd `n`, write `n − 1 = 2ˢ·d` with `d` odd. If `n` is prime, then for any
`a`, either `aᵈ ≡ 1` or `a^(2ⁱ·d) ≡ −1 (mod n)` for some `0 ≤ i < s`. A composite number passes
for a random `a` with probability at most ¼, so 40 independent rounds give an error probability
below 4⁻⁴⁰. Trial division by primes under 5000 removes most candidates first.

**Prime generation.** Random `bits`-bit numbers with the top two bits and the lowest bit set
(top two so that `p·q` has exactly twice as many bits; lowest so it is odd), until one passes
Miller-Rabin.

Tests: known primes (including 2⁶¹−1, 2¹²⁷−1, 2⁵²¹−1), composites including **Carmichael numbers**
(561, 41041, 825265, which fool the simple Fermat test), modular inverse and exponentiation
compared with Python's own for many inputs, and rejection of invalid arguments.

## 2. RSA (`rsa.py`)

### Key generation

1. Pick random primes `p` and `q` of 1024 bits each, rejecting pairs that are too close together
   (Fermat factoring would be fast) .
2. `n = p·q` (2048 bits), `φ(n) = (p−1)(q−1)`.
3. `e = 65537`, which must satisfy `gcd(e, φ(n)) = 1`; otherwise pick new primes.
4. `d = e⁻¹ mod φ(n)`.

Public key `(n, e)`; private key `(n, d, p, q)`. The private key's `repr()` hides `d, p, q` so they
cannot leak through a traceback or log line.

### Raw operations

Encrypting or verifying: `c = mᵉ mod n`. The private operation `m = cᵈ mod n` is computed with the
**Chinese Remainder Theorem**: `m₁ = c^(d mod p−1) mod p`, `m₂ = c^(d mod q−1) mod q`, then
recombine. Two half-size exponentiations are several times faster than one full-size one.

Two protections are included:

- **Blinding.** Compute with `c·rᵉ` for a random `r`, then divide the result by `r`. The
  exponentiation then never sees an attacker-chosen value directly, which defeats timing attacks
  that rely on choosing inputs.
- **Fault check.** The result is re-encrypted and compared with `c` before it is released. A
  faulty CRT half can otherwise leak a prime factor.

### Why padding matters

"Textbook" RSA is deterministic and malleable: the same message always gives the same ciphertext,
and `c₁·c₂` decrypts to `m₁·m₂`. Both RSA uses here are therefore padded.

### RSA-OAEP (encryption, RFC 8017)

Used to transport the 32-byte session master secret. With a hash `H` (SHA-256), mask function
MGF1 (SHA-256 run in counter mode), a random `seed`, and `k` = modulus length in bytes:

```
DB          = H(label) ‖ 00…00 ‖ 01 ‖ message
maskedDB    = DB   ⊕ MGF1(seed,     len(DB))
maskedSeed  = seed ⊕ MGF1(maskedDB, 32)
EM          = 00 ‖ maskedSeed ‖ maskedDB       →  c = EM^e mod n
```

The random seed makes it non-deterministic. Decryption reverses this and checks the leading
zero, the label hash and the `01` separator; **every failure raises the same error** so an
attacker cannot learn which check failed (a classic padding-oracle leak). The `label` is the
session ID, so a wrapped key cannot be reused for another session.

### RSA signatures (PKCS#1 v1.5 with SHA-256)

This is `sha256WithRSAEncryption`, the algorithm X.509 certificates and CSRs name. The message
is hashed, wrapped as

```
EM = 00 01 FF FF … FF 00 ‖ DigestInfo(SHA-256) ‖ hash
```

and raised to `d`. Verification computes `sᵉ mod n`, **rebuilds the expected `EM` itself** and
compares in constant time (rather than parsing the decrypted value, which is the source of
classic signature-forgery bugs). The signature must have exactly the modulus length.

### Tests (`tests/test_public_key.py`)

Mathematical consistency (`p·q = n`, `e·d ≡ 1 mod φ`), raw round trips, CRT result equal to direct
`c^d mod n`, out-of-range values, OAEP with empty/long/binary messages, randomisation, wrong key,
wrong label, tampering, malformed lengths, and:

- **Interoperability with an independent implementation.** Messages we encrypt are decrypted by
  the `cryptography` library and vice versa. Our signatures are **byte-for-byte identical** to its
  signatures for the same key and message (PKCS#1 v1.5 is deterministic, so this is a strict check).

## 3. SHA-256 (`sha256.py`, FIPS 180-4)

The message is padded with a `1` bit, zeros and its 64-bit bit-length, to a multiple of 64 bytes.
Each 64-byte block expands into a 64-word schedule using the σ₀, σ₁ functions
(rotations and shifts) and updates eight 32-bit state words over 64 rounds using `Σ₀, Σ₁, Ch, Maj`
and the 64 round constants (fractional parts of cube roots of the first 64 primes).

Tests: FIPS 180-4 vectors (empty string, `abc`, the 448-bit message) and comparison with
`hashlib` for every length from 0 to 199 bytes, which covers every padding boundary.

## 4. HMAC (`integrity.py`, RFC 2104)

`HMAC(K, m) = H((K ⊕ opad) ‖ H((K ⊕ ipad) ‖ m))`, with `ipad = 0x36…`, `opad = 0x5c…`, and
keys longer than the 64-byte block hashed first. A plain `H(key ‖ m)` would allow
length-extension attacks; HMAC does not.

`constant_time_equal` compares without stopping at the first difference, so response time does
not reveal how many leading bytes of a guessed MAC were right.

Tests: RFC 4231 test cases 1, 2 and 6 (including the key longer than the block size) and
comparison with Python's `hmac`.

## 5. HKDF (`key_derivation.py`, RFC 5869)

*Extract:* `PRK = HMAC(salt, input keying material)`. *Expand:* `T(i) = HMAC(PRK, T(i−1) ‖ info ‖ i)`,
concatenated. One 32-byte master secret becomes **80 bytes**:

| Bytes | Key | Used for |
|---|---|---|
| 16 | encryption key | AES-128 |
| 32 | MAC key | HMAC of every message |
| 32 | confirmation key | HMAC proving the responder derived the same secret |

The salt is the session ID and `info` is a fixed protocol label, so different sessions never
share keys even if a master secret were reused, and keys with different purposes are independent.
Tests: RFC 5869 test case 1, separation, determinism, session binding.

## 6. AES-128 (`aes.py`, FIPS 197)

The state is a 4×4 byte matrix. Encryption: AddRoundKey, then 9 rounds of
SubBytes → ShiftRows → MixColumns → AddRoundKey, then a final round without MixColumns.

- **GF(2⁸) arithmetic.** Bytes are polynomials over GF(2) reduced by `x⁸+x⁴+x³+x+1` (`0x11B`).
  `gf_mul` multiplies by shift-and-XOR, reducing on overflow.
- **S-box.** Not pasted from a table: it is **computed** as the multiplicative inverse in GF(2⁸)
  followed by the AES affine transformation, then checked against known values (`S(0x53) = 0xED`).
- **SubBytes** replaces each byte by its S-box value (the only non-linear step).
- **ShiftRows** rotates row `r` left by `r` positions.
- **MixColumns** multiplies each column by the matrix with rows `[2 3 1 1]` (rotated), in GF(2⁸).
  Decryption uses its inverse `[14 11 13 9]`.
- **Key expansion.** The 16-byte key becomes 44 words: every fourth word applies RotWord, SubWord
  and a round constant (`Rcon`, powers of 2 in GF(2⁸)) before XOR with the word four back.

**CBC mode** (`aes.cbc_encrypt/decrypt`) chains blocks: `Cᵢ = E(Pᵢ ⊕ Cᵢ₋₁)`, `C₀ = IV`. A fresh
random 16-byte IV is drawn for every message, so equal messages encrypt differently. ECB is not
used anywhere.

**PKCS#7 padding** appends `n` bytes of value `n` (1 to 16; a full block if already aligned).
Unpadding validates every padding byte.

Tests (`tests/test_symmetric_encryption.py`): S-box values, GF multiplication examples from the
standard, round keys 1 and 10 of the **key schedule in FIPS 197 Appendix A** (and that exactly 11 round keys are produced), each round step against the
intermediate values of **FIPS 197 Appendix B**, two complete FIPS 197 block vectors (encrypt and
decrypt), the **NIST SP 800-38A CBC vector** (4 blocks), padding round trips and every invalid
padding form, empty/short/long/Unicode messages, fresh IVs, wrong key, malformed ciphertext,
wrong key length.

## 7. Authenticated encryption (`authenticated_encryption.py`)

CBC alone provides confidentiality but not integrity: an attacker can flip bits in ciphertext
and predictably alter the plaintext, and padding errors can leak plaintext (padding oracle).
So messages use **Encrypt-then-MAC**:

```
iv, ciphertext = AES-128-CBC(enc_key, plaintext)
tag            = HMAC-SHA256(mac_key,  len(header) ‖ header ‖ iv ‖ ciphertext)
send           = header, iv, ciphertext, tag
```

`header` holds the protocol version, session ID, sender, recipient and sequence number, so those
cannot be altered or replayed either. On receipt, **the tag is verified first**; only if it
matches is anything decrypted. Encryption and MAC keys are independent (HKDF).

Tests (`tests/test_integrity.py`): a valid message verifies; modified ciphertext, IV, tag,
truncated tag, wrong MAC key and modified header are all rejected; and a test that **replaces
`aes.cbc_decrypt` with a function that fails the test if called**, proving decryption never runs
on unauthenticated data.

## 8. Key establishment: RSA key transport, authenticated

This is **key transport**, not key agreement: one party (the initiator) chooses the secret and
encrypts it to the other. It is *not* Diffie-Hellman. Steps and diagrams are in
[architecture.md](architecture.md); the cryptographic content is:

1. The initiator takes the responder's public key **from a verified certificate**.
2. `wrapped = RSA-OAEP(responder key, master secret, label = session_id)`.
3. The initiator signs the handshake (sender, recipient, session ID, timestamp, both certificate
   fingerprints, `wrapped`). The responder verifies it with the initiator's **certified** key.
   This is what stops an attacker from substituting their own key material.
4. The responder replies with a signature over the handshake hash and
   `HMAC(confirm_key, handshake hash)`. The initiator checks both. This **key confirmation**
   proves the responder holds the same master secret.
5. Both derive `(enc_key, mac_key, confirm_key)` with HKDF.

**Key lifetime.** A session ends at the earliest of: the configured lifetime (default 600 s), the
expiry of either party's certificate, or an explicit close. After that a new handshake picks a new
master secret. **Session identification:** a random 128-bit session ID in every message.
**Directions:** each direction is its own session with its own keys.

**Known limitation:** because RSA encrypts the master secret, there is no forward secrecy. A
recorded session can be decrypted by someone who later obtains the responder's private key.
Diffie-Hellman with fresh ephemeral values would fix this, at the cost of a second algorithm.

## 9. Randomness

All secrets (primes, session IDs, master secrets, IVs, OAEP seeds, blinding factors) come from
Python's `secrets` module, which uses the operating system's cryptographically secure generator.
The `random` module is never imported; a test enforces it.

## 10. Verification summary

| Check | Result source |
|---|---|
| AES-128 against FIPS 197 and NIST SP 800-38A | `test_symmetric_encryption.py` |
| SHA-256 against FIPS 180-4 and `hashlib` | `test_integrity.py` |
| HMAC against RFC 4231; HKDF against RFC 5869 | `test_integrity.py` |
| RSA mathematics, OAEP and signature behaviour | `test_public_key.py` |
| RSA/OAEP/signatures agree with an independent implementation | `test_public_key.py`, `test_certificates.py` |
| No crypto library, no `hashlib`/`hmac`, no built-in 3-argument `pow` | `test_from_scratch.py` |

Measured cost on the development machine (`uv run python scripts/benchmark.py`, output in
[benchmark-output.txt](benchmark-output.txt)): encrypting a short message takes under 1 ms; the
private-key operations paid once per session take about 10 ms; and a full message over real HTTP
between two running instances takes about 26 ms (about 140 ms when a new certificate check and
handshake are included). RSA-2048 key generation took 0.4 s in the benchmark run and varies
considerably from run to run, as prime search does.
