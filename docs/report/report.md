@@cover

@@toc

# 1. Introduction

## 1.1 The project

**CipherLink. Secure Communication. Verified Identity.** A certificate-authenticated, end-to-end encrypted messaging application built on a custom cryptographic implementation and a trusted PKI infrastructure.

This report documents CipherLink, an implementation of the official project *End-to-End Messaging Application: Secure Messaging with Certificate-Based Authentication Using a Simple PKI*. Two messaging instances exchange encrypted messages over HTTP. A separate Certificate Authority (CA) signs an X.509 certificate that binds each instance's identity to its RSA public key. Before an instance uses a peer's key, it retrieves that certificate from the CA and verifies it against a root certificate that was installed on it beforehand.

The report describes the code as it is. Where the behaviour falls short of the specification or has a security limitation, the report says so (Sections 9, 11 and 13).

## 1.2 Selected technologies

| Area | Specification allows | This project uses |
|---|---|---|
| Language | Python or C# | Python (3.12 or later; the evidence in this report was produced on 3.13.14) |
| Public-key / key exchange | RSA or Diffie-Hellman | **RSA-2048** (OAEP key transport and PKCS#1 v1.5 signatures) |
| Symmetric encryption | AES or DES | **AES-128** in CBC mode |
| Integrity | not prescribed | HMAC-SHA-256 in Encrypt-then-MAC order |
| Protocol | HTTP | HTTP/1.1 with JSON bodies (FastAPI, Uvicorn, httpx) |
| Certificates | X.509 and CSR | X.509 v3 and PKCS#10, encoded with asn1crypto |
| Interface | simple GUI | Web interface (HTML, CSS, JavaScript) served by each instance |

RSA was chosen over Diffie-Hellman because one algorithm then serves certificate signatures, CSR proof of possession, handshake signatures and key transport. AES was chosen over DES because DES has a 56-bit effective key, which can be searched exhaustively.

## 1.3 Terminology

| Term | Meaning in this report |
|---|---|
| Instance / endpoint | A messaging process with its own identity, key pair and certificate (for example *ahmad*, *martin*) |
| CA | The Certificate Authority process, the trusted third party |
| Trust anchor | The CA's self-signed root certificate, stored on each instance as `trusted_ca.crt` |
| CSR | Certificate Signing Request (PKCS#10) |
| Session | A directional set of symmetric keys established by one handshake |
| MAC | Message Authentication Code (here HMAC-SHA-256) |

# 2. System Architecture

## 2.1 Components

@@diagram architecture

| Component | Source | Responsibility |
|---|---|---|
| Certificate Authority | `cipherlink/ca/authority.py`, `ca/app.py`, `ca/static/` | Key pair and root certificate, identity registry, enrollment, renewal, retrieval, status page |
| Instance identity | `cipherlink/instance/identity.py` | Own key pair and certificate, enrollment and renewal requests, retrieval and verification of peer certificates |
| Messaging logic | `cipherlink/instance/messaging.py` | Handshake, sessions, encryption, delivery, replay protection |
| Instance HTTP service and GUI | `cipherlink/instance/app.py`, `instance/static/` | Peer-facing routes, local GUI routes and pages |
| PKI library | `cipherlink/pki/certificates.py` | Building, signing, parsing and verifying certificates and CSRs |
| Cryptography | `cipherlink/crypto_core/` | RSA, AES, SHA-256, HMAC, HKDF, padding, number theory |
| Command line | `cipherlink/cli.py`, `identity_admin.py`, `run_examiner_demo.ps1` | Setup, starting services, identity management, demonstration helpers |

## 2.2 Trust boundaries

Everything received from the network is treated as untrusted. Request bodies are validated by Pydantic models that reject unknown fields. A certificate received from the CA is not trusted because of where it came from: it is trusted only if it verifies against the local root certificate. This is why the CA connection can be plain HTTP without letting an attacker substitute a key.

By default every service listens on 127.0.0.1. The GUI routes additionally require a loopback client address, a loopback `Host` name and, for state-changing requests, the header `X-CipherLink-UI: 1`.

# 3. Cryptographic Implementation

## 3.1 What is implemented by hand and what is not

| Category | Items | Source |
|---|---|---|
| **Implemented in this project** | gcd, extended Euclid, modular inverse, square-and-multiply, Miller-Rabin, prime generation; RSA key generation, CRT private operation with blinding, OAEP, PKCS#1 v1.5 signatures; AES-128 (S-box, key schedule, rounds, CBC); PKCS#7; SHA-256; HMAC; HKDF; Encrypt-then-MAC | `cipherlink/crypto_core/` |
| **Standard library, supporting** | Python `int` (big-number arithmetic), `secrets` (operating-system random numbers), `base64`, `struct`, `json` | Python |
| **Third-party, encoding only** | `asn1crypto`: DER/PEM encoding and parsing of keys, X.509 certificates and CSRs. It performs no signing or verification for the application | `pki/certificates.py` |
| **Third-party, not cryptographic** | FastAPI, Pydantic, Uvicorn (HTTP server and validation), httpx (HTTP client) | services |
| **Third-party cryptography, tests only** | `cryptography`: an independent reference used by the test suite. The application never imports it | `tests/` |

No core algorithm relies on an external implementation. This is enforced by `tests/test_from_scratch.py`, which fails if application code imports a cryptographic library such as `hashlib`, `hmac`, `ssl` or `cryptography`, uses the built-in three-argument `pow()` or a weak random source, or uses `asn1crypto` for anything other than encoding. Python's arbitrary-precision integers are the one building block that is not re-implemented: the specification forbids external libraries for *encryption and decryption*, and integer multiplication and remainder are language primitives.

## 3.2 Number-theoretic foundation

**Source:** `crypto_core/mathematical_operations.py`

| Function | Input → output | Method |
|---|---|---|
| `gcd(a, b)` | two integers → greatest common divisor | Euclid: gcd(a, b) = gcd(b, a mod b) |
| `extended_gcd(a, b)` | → (g, x, y) with a·x + b·y = g | Iterative extended Euclidean algorithm |
| `mod_inverse(a, m)` | → x with a·x ≡ 1 (mod m) | From `extended_gcd`; raises if gcd(a, m) ≠ 1 |
| `mod_exp(b, e, m)` | → b^{e} mod m | Right-to-left square-and-multiply, O(log e) multiplications |
| `is_probable_prime(n, rounds=40)` | → true/false | Trial division by primes below 5000, then Miller-Rabin |
| `generate_prime(bits)` | → random probable prime | Random odd candidate with the top two bits set, repeated until prime |

**Miller-Rabin.** Write n − 1 = 2^{s}·d with d odd. A prime n satisfies, for every base a, either a^{d} ≡ 1 or a^{2^i·d} ≡ −1 (mod n) for some i < s. A composite passes one random base with probability at most 1/4, so 40 rounds bound the error by 4^{−40}.

## 3.3 RSA

**Source:** `crypto_core/rsa.py`; follows RFC 8017.

**Purpose in the application:** (1) the CA signs certificates and endpoints sign CSRs, renewal requests and handshakes; (2) the sender of a handshake encrypts the session master secret to the recipient's certified public key.

### 3.3.1 Mathematical foundation

Choose two large primes p and q and set n = p·q and φ(n) = (p − 1)(q − 1). Choose e coprime to φ(n) and compute d = e^{−1} mod φ(n). Encryption is c = m^{e} mod n and decryption is m = c^{d} mod n. It works because e·d ≡ 1 (mod φ(n)), so m^{ed} ≡ m (mod n) by Euler's theorem and the Chinese Remainder Theorem. Security rests on the difficulty of factoring n.

### 3.3.2 Key generation and management

`generate_keypair(bits=2048)` generates two 1024-bit primes, rejects pairs that are too close together (which would allow Fermat factoring), requires gcd(65537, φ) = 1 and returns `PrivateKey(n, e, d, p, q)`. The secret fields are excluded from the object's printed form so they cannot leak into logs.

| Key | Generated by | Stored as | Ever transmitted? |
|---|---|---|---|
| CA key pair | `cipherlink setup` → `CertificateAuthority.initialize` | `data/ca/ca.key` (PKCS#8 PEM, owner-only) | Private part: never. Public part: inside `ca.crt` |
| Instance key pair | the instance, at first start (`Identity.key`) | `data/<name>/private.key` (owner-only) | Private part: never. Public part: inside the CSR and certificate |

The private key files are not encrypted at rest; protection is by file permissions.

### 3.3.3 Private-key operation

`private_operation(key, c)` computes c^{d} mod n with two refinements:

1. **Blinding.** The input is multiplied by r^{e} for a random r, and the result divided by r, so the running time does not depend directly on an attacker-chosen c.
2. **Chinese Remainder Theorem.** m1 = c^{d mod (p−1)} mod p, m2 = c^{d mod (q−1)} mod q, h = q^{−1}(m1 − m2) mod p, m = m2 + h·q. This is several times faster than one full-size exponentiation.

The result is checked by re-encrypting it before release, because a fault in one CRT half can reveal a prime factor.

### 3.3.4 RSAES-OAEP (key transport)

`oaep_encrypt(public_key, message, label)` builds DB = SHA-256(label) || 00…00 || 01 || message, draws a random 32-byte seed, masks DB with MGF1(seed) and the seed with MGF1(maskedDB), and applies the public operation to 00 || maskedSeed || maskedDB. `oaep_decrypt` reverses the steps and raises the same error for every failure, so the caller learns nothing about which check failed. The handshake uses the session identifier as the label, which binds the wrapped key to that session. For a 2048-bit key at most 190 bytes can be encrypted; the application encrypts a 32-byte master secret.

### 3.3.5 RSASSA-PKCS1-v1_5 signatures

`sign(private_key, message)` computes EM = 00 01 FF…FF 00 || DigestInfo || SHA-256(message), then EM^{d} mod n. `verify` recomputes EM and compares it with signature^{e} mod n. This is the X.509 algorithm `sha256WithRSAEncryption`, so the certificates are standard: the test suite shows the reference library accepts them and that our signatures are byte-for-byte identical to its signatures.

### 3.3.6 Limitations

RSA key transport provides **no forward secrecy**: someone who records traffic and later obtains an instance's private key can recover past session keys. Python arithmetic is not constant-time; blinding reduces but does not remove timing leakage. The implementation has not been independently audited.

## 3.4 AES-128

**Source:** `crypto_core/aes.py`; follows FIPS 197.

**Purpose:** encrypts and decrypts the content of every message.

### 3.4.1 Mathematical foundation

AES is a substitution-permutation network on a 16-byte state arranged as a 4×4 matrix. Bytes are elements of the field GF(2^{8}) with the reduction polynomial x^{8} + x^{4} + x^{3} + x + 1 (0x11B). `gf_mul(a, b)` multiplies in this field by shift-and-XOR. The S-box is not typed in as a table: `_build_sboxes()` computes it from its definition, the multiplicative inverse in GF(2^{8}) followed by an affine transformation and the constant 0x63.

### 3.4.2 Key schedule and rounds

`expand_key(key)` expands 16 bytes into 11 round keys (44 words) using RotWord, SubWord and the round constants.

| Step | Function | Effect |
|---|---|---|
| Initial | `add_round_key` | XOR with round key 0 |
| Rounds 1–9 | `sub_bytes`, `shift_rows`, `mix_columns`, `add_round_key` | Non-linear substitution, row rotation, column mixing by the matrix [2 3 1 1], key addition |
| Round 10 | `sub_bytes`, `shift_rows`, `add_round_key` | As above, without MixColumns |

`decrypt_block` applies the inverse functions in reverse order.

### 3.4.3 CBC mode and padding

`cbc_encrypt(plaintext, key, iv)` computes C_{i} = E_{K}(P_{i} XOR C_{i−1}) with C_{0} = IV; `cbc_decrypt` computes P_{i} = D_{K}(C_{i}) XOR C_{i−1}. A fresh random 16-byte IV is drawn for every message, so equal plaintexts give different ciphertexts. `padding.pad` adds PKCS#7 padding (n bytes of value n, a full block if already aligned).

**Limitation:** the implementation uses table lookups indexed by secret data, which in principle exposes it to cache-timing attacks.

## 3.5 SHA-256, HMAC and HKDF

| Algorithm | Source and standard | How it works | Used for |
|---|---|---|---|
| SHA-256 | `sha256.py`, FIPS 180-4 | Padding with the bit length, 64-word message schedule, 64 compression rounds per 512-bit block; output 32 bytes | Signatures, OAEP, fingerprints, HMAC |
| HMAC | `integrity.py`, RFC 2104 | H((K XOR opad) \|\| H((K XOR ipad) \|\| m)); `constant_time_equal` compares tags without early exit | Message integrity, enrollment proof, key confirmation |
| HKDF | `key_derivation.py`, RFC 5869 | PRK = HMAC(salt, secret); T(i) = HMAC(PRK, T(i−1) \|\| info \|\| i) | Deriving session keys |

`derive_session_keys(master_secret, session_id)` produces 80 bytes: a 16-byte AES key, a 32-byte MAC key and a 32-byte key-confirmation key. Using separate keys for separate purposes is deliberate.

## 3.6 Authenticated encryption

**Source:** `crypto_core/authenticated_encryption.py`

Encryption alone does not protect integrity: CBC ciphertext can be altered so that the decrypted text changes predictably. The project therefore uses **Encrypt-then-MAC**:

1. `encrypt`: draw IV; C = AES-CBC(pad(plaintext)); tag = HMAC(K_{mac}, len(AD) || AD || IV || C).
2. `decrypt`: recompute the tag and compare in constant time **before** any decryption or unpadding.

The associated data (AD) is the canonical encoding of the cleartext header (`version`, `session_id`, `sender`, `recipient`, `seq`), so none of those fields can be changed without detection. Checking the MAC first also removes padding-oracle attacks.

## 3.7 Integration with the messaging workflow

| Moment | Algorithms | Function |
|---|---|---|
| Enrollment | RSA key generation, signature (CSR), HMAC (proof) | `Identity._enroll` |
| Certificate issuance | RSA signature by the CA | `pki.issue_certificate` |
| Certificate verification | RSA verify, SHA-256 | `pki.verify_certificate` |
| Handshake | random secret, OAEP, signatures, HKDF, HMAC confirmation | `Messenger._handshake`, `accept_handshake` |
| Every message | AES-128-CBC, HMAC-SHA-256 | `Messenger._transmit`, `accept_message` |

# 4. PKI Architecture and Certificate Lifecycle

## 4.1 Roles

| Certificate Authority | Messaging endpoint |
|---|---|
| Generates and protects its own key pair | Generates and keeps its own key pair |
| Decides which identities may enroll | Proves it is authorized (enrollment token) and owns its key (CSR signature) |
| Signs, renews and serves certificates | Stores its certificate; asks for renewal when it expires |
| Never receives an endpoint private key over the network | Verifies every peer certificate itself; does not delegate trust decisions to the CA's HTTP answer |

The CA is a trusted third party: an instance accepts a public key as belonging to *martin* only because the CA, whose key it already trusts, signed a statement saying so.

## 4.2 CA initialization and certificate management

`CertificateAuthority.initialize` generates an RSA-2048 key pair, writes `ca.key` (owner-only), builds a self-signed root certificate *CipherLink Root CA* valid for 3650 days, and creates `registry.json`. It refuses to overwrite an existing CA. On every later start the constructor checks that `ca.key` matches `ca.crt`.

The registry holds, for each identity, its enrollment token, its current certificate and a history of issued serial numbers, fingerprints and validity periods. It is a JSON file written atomically (`storage.write_text` writes a temporary file and renames it).

| Certificate field | Root certificate | Endpoint certificate |
|---|---|---|
| Subject / issuer | CipherLink Root CA / itself | identity (common name) / CipherLink Root CA |
| Validity | 3650 days | `--validity` seconds (default 86400), never beyond the root's expiry; starts 30 s early for clock skew |
| Serial | random 120-bit number | random 120-bit number |
| basicConstraints (critical) | CA: true, path length 0 | CA: false |
| keyUsage (critical) | keyCertSign, cRLSign | digitalSignature, keyEncipherment |
| Other | subject and authority key identifiers | key identifiers and subjectAltName (DNS name = identity) |
| Signature | sha256WithRSAEncryption | sha256WithRSAEncryption |

## 4.3 Trust establishment

`cipherlink setup` (and `identity add`) **copies** `ca.crt` into each instance folder as `trusted_ca.crt`. This is an out-of-band provisioning step performed on the administrator's machine. `Identity.__init__` reads this file and there is no code path that downloads a root certificate from the network, so an instance never blindly trusts a CA key received over an unauthenticated connection. `setup` also prints the root's SHA-256 fingerprint, and the CA status page shows the same value for manual comparison.

## 4.4 Enrollment

@@diagram enrollment

| Step | What happens | Implementation |
|---|---|---|
| 1 | The instance starts and begins initialization in a background thread | `instance/app.py`, `lifespan` → `initialize` |
| 2 | It checks for a stored certificate and its validity | `Identity.status`, `ensure_certificate` |
| 3 | It loads or generates its RSA-2048 key pair | `Identity.key` |
| 4 | It builds a CSR containing its identity and public key, signed with its private key | `pki.create_csr` |
| 5 | It computes proof = HMAC(token, "cipherlink-enroll-v1" + CSR) and sends CSR and proof | `Identity._enroll`, `enrollment_proof` |
| 6 | The CA parses the CSR and verifies its signature (proof of possession), checks the identity syntax, RSA key size (2048–4096) and exponent 65537 | `pki.verify_csr` |
| 7 | The CA checks authorization: the proof must match the token registered for that identity | `CertificateAuthority.enroll` |
| 8 | The CA signs and issues the certificate and records it | `_issue`, `pki.issue_certificate` |
| 9 | The instance verifies the returned certificate (and that it contains its own key) before storing it | `Identity._accept_issued` |

The token itself never crosses the network. An unknown identity and a wrong token receive the same answer, so identities cannot be probed. A token cannot be used to certify a second, different key while a certificate is on file (HTTP 409).

## 4.5 Renewal

**Detection.** Expiry is detected when the instance checks its own certificate: at startup, before sending, before accepting a handshake, and when the user presses *Renew certificate*. There is no background timer, so an idle instance keeps an expired certificate until one of these events.

**Request.** `Identity._renew` builds a new CSR, and signs the text ("cipherlink-renew-v1", timestamp, SHA-256 of the current certificate, CSR) with its private key.

**CA checks** (`CertificateAuthority.renew`): CSR signature; timestamp within 120 s; the presented certificate is genuine and matches the identity (expiry is allowed here); the request is signed with that certificate's private key; and it is the **most recent** certificate for the identity.

**Delivery.** The new certificate is returned with status 201, verified by the instance and written over `certificate.crt`.

## 4.6 Retrieval

Instance A requests `GET /certificates/{identity}` using B's registered identity. The CA answers `{"identity": ..., "certificate": "<PEM>"}` or 404 `certificate_not_found`. Retrieval is done by `Identity.fetch_peer_certificate`, which is the only way the rest of the code obtains another party's public key. Certificates are not cached: every new handshake retrieves and verifies again.

## 4.7 Verification

`pki.verify_certificate(text, trust_anchor, expected_identity)` applies these checks in order. Any failure raises an error, nothing is encrypted and the key exchange is aborted.

| Check | Failure code |
|---|---|
| The trusted root itself is self-consistent and currently valid | `invalid_signature`, `certificate_expired` |
| The certificate parses | `malformed_certificate` |
| Its issuer is the trusted root | `untrusted_certificate` |
| The CA's RSA signature over the certificate verifies | `invalid_signature` |
| It is an end-entity certificate with digitalSignature and keyEncipherment, and no unknown critical extension | `invalid_key_usage` |
| The public key is RSA with an acceptable size and exponent | `invalid_public_key` |
| The common name equals the intended recipient | `identity_mismatch` |
| The current time is within the validity period | `certificate_not_yet_valid`, `certificate_expired` |

Only after all checks pass is the public key extracted (`CertificateInfo.public_key`). The identity check uses the subject common name; the subjectAltName is written but not compared.

## 4.8 Removal of identities (no revocation)

An identity can be removed with `cipherlink identity remove NAME` or from the CA page. The CA then answers 404 for its certificate, other instances drop it from their recipient lists and forget its sessions, and its local key and certificate are deleted. This is **not revocation**: a certificate that was already issued remains cryptographically valid until it expires, and there is no CRL or OCSP.

# 5. System Workflows

## 5.1 Workflow A: initial CA setup

`cipherlink setup` performs the whole provisioning step:

1. Creates the data folder with a marker file.
2. Generates the CA key pair and root certificate.
3. Registers each identity and creates a random enrollment token.
4. Writes each instance's `config.json` (port, CA URL, peer URLs, token) and copies `trusted_ca.crt`.
5. Prints the root fingerprint and the commands to start the services.

Actual output of the evidence run:

@@result setup_output

## 5.2 Workflow B: endpoint initialization

@@diagram initialization

## 5.3 Workflow C: certificate enrollment

This is the sequence of Section 4.4. The CA log of the evidence run records each issuance. The rejected enrollment in it is the deliberate wrong-proof test of Section 8.1.

@@file logs_ca.txt

## 5.4 Workflow D: secure communication establishment

@@diagram handshake

1. A checks that B is a configured recipient and that A's own certificate is valid.
2. A retrieves and verifies B's certificate (Section 4.7).
3. A draws a random 16-byte `session_id` and a random 32-byte master secret, and encrypts the secret to B's public key with RSA-OAEP (label = session_id).
4. A signs the whole handshake and POSTs it to B's `/handshake`.
5. B checks the recipient name and timestamp (60 s window), retrieves and verifies A's certificate, checks that A is a known peer, compares certificate fingerprints, verifies A's signature, rejects a repeated `session_id`, and decrypts the secret.
6. Both sides derive keys with HKDF. B replies with a signature over the handshake hash and an HMAC made with the confirmation key.
7. A verifies B's signature and the confirmation value. If they match, the session is established.

A session lasts 600 s by default and never beyond the expiry of either certificate. Each direction has its own session, so B's replies start B's own handshake with a fresh verification of A.

## 5.5 Workflow E: message transmission

@@diagram message

1. The text (at most 10 000 characters) is encoded as UTF-8.
2. The sender ensures a session exists and takes the next sequence number.
3. It encrypts and authenticates the message (Section 3.6).
4. It POSTs the JSON packet to the receiver's `/messages`.
5. The receiver finds the session, checks sender and recipient, verifies the MAC, decrypts, rejects a sequence number that is not higher than the last one, and records the message.
6. It answers 201 `{"status": "delivered", "seq": n}`.

If the receiver no longer knows the session (for example after a restart) it answers 409 `unknown_session`; the sender performs one new handshake and resends.

# 6. HTTP Communication

All bodies are JSON. Errors from both services have one shape: `{"error": {"code": "...", "message": "..."}}`.

## 6.1 Certificate Authority API

| Method | Endpoint | Purpose | Input | Expected response |
|---|---|---|---|---|
| GET | `/health` | Liveness | none | 200 `{"status","service":"ca"}` |
| POST | `/enroll` | Issue first certificate | `csr`, `proof` (64 hex) | 201 `{"certificate"}`; 200 if the same request is repeated; 400, 403, 409 |
| POST | `/renew` | Renew certificate | `csr`, `certificate`, `timestamp`, `signature` | 201 `{"certificate"}`; 400, 403, 409 |
| GET | `/certificates/{identity}` | Retrieve a certificate | identity in the path | 200 `{"identity","certificate"}`; 400, 404 |
| GET | `/status` | Public summary | none | 200 root, validity, server time, identities |
| GET | `/` | CA web page | none | 200 HTML |
| POST | `/admin/identities` | Add identity and start its instance (local only) | `identity`; header `X-CipherLink-UI: 1` | 201 `{"identity","port","url"}`; 400, 403, 409, 500, 503 |
| DELETE | `/admin/identities/{identity}` | Remove identity (local only) | header `X-CipherLink-UI: 1` | 200 `{"identity","status":"removed"}`; 400, 403, 409, 500, 503 |

## 6.2 Messaging instance API: routes used by peers

| Method | Endpoint | Purpose | Input | Expected response |
|---|---|---|---|---|
| GET | `/health` | Liveness and identity | none | 200; 410 if the identity was removed |
| GET | `/identity` | Identity name | none | 200 `{"identity"}` |
| GET | `/certificate/status` | State of own certificate | none | 200 `{"state","detail","certificate"}` |
| POST | `/handshake` | Establish a session | `version`, `session_id`, `sender`, `recipient`, `timestamp`, `sender_fingerprint`, `recipient_fingerprint`, `encrypted_key`, `signature` | 201 `{"session_id","confirmation","signature"}`; 400, 401, 409, 503 |
| POST | `/messages` | Deliver an encrypted message | `version`, `session_id`, `sender`, `recipient`, `seq`, `iv`, `ciphertext`, `tag` | 201 `{"status":"delivered","seq"}`; 400, 401, 409 |

## 6.3 Messaging instance API: routes used by its own GUI (loopback only)

| Method | Endpoint | Purpose | Input | Expected response |
|---|---|---|---|---|
| GET | `/` and `/static/*` | GUI files | none | 200 |
| GET | `/ui/api/state` | Everything the page displays | none | 200 identity, CA, certificate, peers, messages, activity |
| POST | `/ui/api/send` | Send a message | `recipient`, `text` | 201 message record; 4xx/5xx error |
| POST | `/ui/api/verify` | Retrieve and verify a peer certificate | `peer` | 200 certificate details; 403, 404, 502, 503 |
| POST | `/ui/api/renew` | Enroll or renew now | none | 200 certificate status; 403, 503 |
| POST | `/ui/api/end-session` | Forget the outbound session | `peer` | 200 `{"status":"ok"}` |

POST requests to these routes must carry `X-CipherLink-UI: 1`. A custom header cannot be added by a cross-site HTML form, which blocks cross-site request forgery.

# 7. Graphical User Interface

The specification asks for a simple graphical interface for using any instance. Each instance serves its own web page, so the same interface works for every instance. The page polls `/ui/api/state` every 1.5 seconds and inserts all dynamic text with `textContent`, so message content is never interpreted as HTML. Both the messaging page and the CA page use a dark theme.

| Component | Responsibility |
|---|---|
| Header | Identity and address; CA reachability and own certificate status, each as an icon with words |
| Conversation head | *Talking with* (recipient), whether the peer answers, session state, **Check certificate**, **End session** |
| Message list | Sent (right) and received (left) messages; **What travelled over HTTP** shows the exact encrypted packet |
| Composer | Text box; Enter sends, Shift+Enter inserts a line; **Send** |
| Your certificate | State, expiry, **Certificate details**, **Renew certificate** |
| What's happening | Timestamped log of protocol steps and rejections; it never contains keys |
| Notices and errors | Plain-language title, the server's message and its error code |

**Starting and connecting.** A user runs `cipherlink instance NAME` (or the launcher script) and opens the address shown. Peers are configured in `config.json`, so there is nothing to connect by hand: the user picks a recipient and types.

**Layering.** The page calls only the local `/ui/api` routes. The routes call `Identity` and `Messenger`, which call `crypto_core` and `pki` and make the HTTP requests to the CA and the peer. No cryptography runs in the browser.

## 7.1 Screenshots from the running application

@@image ahmad-main.jpg | Figure 1. Ahmad's page during the evidence run: conversation with Martin, session state, own certificate and the protocol log.

@@image martin-main.jpg | Figure 2. Martin's page receiving and replying. Each received message is marked as integrity-checked before decryption.

@@image ahmad-certificate.jpg | Figure 3. Certificate details of the local instance.

@@image ahmad-rejected.jpg | Figure 4. A certificate with an altered signature is rejected by *Check certificate*, and the rejection is logged.

@@image ca-page.jpg | Figure 5. The CA page: trust anchor fingerprint, registered identities, certificate history and identity management.

# 8. Error Handling

"Aborted" means no message is delivered and no session is created by that operation.

| Scenario and cause | Detected by | Handling and response | Outcome |
|---|---|---|---|
| Malformed request: missing, extra or wrongly typed fields, invalid JSON | Pydantic models; `install_error_handlers` | 400 `malformed_request`, naming fields without echoing values | Aborted |
| Invalid base64 in a protocol field | `unb64` | 400 `malformed_request` | Aborted |
| Invalid CSR (unparseable, bad signature, bad key) | CA, `verify_csr` | 400 `invalid_csr` | Aborted |
| Rejected enrollment: unknown identity or wrong proof | CA, `enroll` | 403 `enrollment_rejected`; logged | Aborted |
| Second enrollment with a different key | CA | 409 `already_enrolled` | Aborted |
| Rejected renewal: stale timestamp, foreign certificate, wrong signature | CA, `renew` | 403 `renewal_rejected` | Aborted |
| Renewal with a superseded certificate | CA | 409 `renewal_rejected` | Aborted |
| Missing peer certificate | instance (CA answers 404) | 404 `certificate_not_found` (401 to a handshake sender) | Aborted |
| Certificate retrieval failure (bad status or body) | instance | 502 `certificate_retrieval_failed` | Aborted |
| Expired, not yet valid, forged, untrusted or wrong-identity certificate | instance, `verify_certificate` | 403 with the specific code; activity shows REJECTED | Aborted |
| Own certificate missing or expired | instance, `ensure_certificate` | Enrolls or renews automatically | Continues if the CA approves |
| Own certificate or key file corrupted | instance | 503 `local_certificate_invalid` / 500 `local_storage_error`; a corrupted key is reported, not replaced | Aborted |
| CA unavailable | instance, `_call_ca` | 503 `ca_unavailable` | New sessions aborted; open sessions continue |
| Peer unavailable | sender, `_post` | 503 `peer_unavailable` | Aborted; the typed text stays in the GUI |
| Key mismatch: handshake for another certificate, undecryptable or different key | receiver or sender | 409 / 400 / 502 `key_mismatch`; 400 `invalid_key_exchange`; 401 `certificate_mismatch` | Aborted |
| Forged or stale handshake | receiver | 401 `invalid_handshake_signature`, 401 `stale_handshake`, 400 `wrong_recipient` | Aborted |
| Replayed handshake or message | receiver | 409 `replay_detected` | Aborted |
| Tampered message | receiver, MAC check | 401 `integrity_failure`; not decrypted | Aborted |
| Session unknown or expired | receiver | 409 `unknown_session` / `session_expired` | Sender re-keys once and resends |
| Recipient not configured | sender | 404 `unknown_peer` | Aborted |
| Sender refused by the recipient | sender | 502 `key_exchange_failed` or `delivery_failed`, quoting the peer's code | Aborted |
| GUI route called remotely or without the header | `local_only` | 403 `local_only` | Aborted |
| Unexpected exception | both services | 500 `internal_error` with no internal details | Aborted |

Status codes follow one scheme: 201 for something created or delivered, 200 for reads, 400 for bad input, 401 for failed authentication, 403 for refusal, 404 for unknown items, 409 for conflicts and replays, 410 for a removed identity, 500, 502 and 503 for server, upstream and availability failures.

## 8.1 Real error responses

Each response below was returned by the running application during the evidence run.

@@errors

For invalid JSON the message reads "invalid or missing: 1" (the number is the position of the parse error). The status and code are correct, but the wording is not helpful.

# 9. Non-Functional Requirements

## 9.1 Performance

Measured with `scripts/benchmark.py` on the development computer (Windows 11, Python 3.13.14). Timings depend on the machine.

@@file benchmark.txt

For short text messages encryption and decryption each take about 1 ms. Certificate verification takes under 10 ms of computation; retrieval adds one local HTTP request. A handshake (two certificate retrievals and verifications, OAEP, two signatures) is paid once per session, after which messages use only the symmetric path. These are loopback measurements; a real network would add latency.

## 9.2 Reliability

- A message is reported as delivered only after the receiver answers 201.
- A lost enrollment response can be retried: the CA returns the same certificate.
- A receiver restart is recovered automatically by one new handshake.
- Files are written atomically, so a crash does not leave half a certificate.
- The CA is a single point of dependency for *new* sessions; established sessions do not need it.
- Sessions and message history are held in memory and are lost on restart. There is no offline queue: a message to an unreachable peer fails and must be sent again.

## 9.3 Security

| Property | Implemented protection | Remaining limitation | Recommended improvement |
|---|---|---|---|
| Confidentiality | AES-128-CBC, fresh IV, per-session keys | Metadata (who, when, size) is visible over HTTP | TLS for transport |
| Integrity | HMAC-SHA-256, verified before decryption; header covered; sequence numbers | Replay of a handshake is possible within 60 s of a receiver restart, but yields an unusable session | Persist seen session IDs |
| Public-key authentication | CA-signed certificates, signed handshake, key confirmation | One CA, no chain, no revocation | CRL or OCSP |
| Private-key protection | Generated locally, never transmitted, owner-only file permission (verified with `icacls`) | Not encrypted at rest | Passphrase or operating-system key store |
| Certificate validation | All checks of Section 4.7 before any use of the key | Common name only | Compare subjectAltName |
| Trust establishment | Root copied in during setup; never downloaded | Relies on the setup machine being trustworthy | Manual fingerprint comparison on separate machines |
| Forward secrecy | none | A stolen private key exposes recorded sessions | Ephemeral Diffie-Hellman signed with the certificate key |
| Side channels | RSA blinding, constant-time MAC comparison | Pure Python is not constant-time; AES uses table lookups | Use an audited library in production |
| Availability and abuse | Input size limits | No rate limiting | Rate limits |

### 9.3.1 Limitation of identities added from the CA page

The command-line workflow and the launcher script run every instance as its own process. An identity created with **Add identity** on the CA page is different: `ca/app.py` (`_start_instance_service`) runs the new instance **as a thread inside the CA process**. Its private key is still generated by instance code and never sent over HTTP, but it then lives in the CA process's memory, and the CA process also creates and deletes that instance's files. This weakens the specified separation between CA and endpoint. For a strict demonstration, add identities with `cipherlink identity add NAME` and start each with `cipherlink instance NAME`.

The CA's identity-administration routes are also protected only by loopback checks and a custom header. Any program running on the same computer can add or remove identities.

## 9.4 Relation to current standards

Several algorithms used here were first standardised many years ago. The specifications cited for them remain the reference, but newer work affects how a production system should be built:

- **Key sizes and algorithm approval.** NIST SP 800-57 Part 1 Rev. 5 [14] and SP 800-131A Rev. 2 [15] give the current guidance on security strength, and SP 800-56B Rev. 2 [16] covers key establishment with RSA, including RSA-OAEP key transport.
- **Block cipher modes.** NIST published a draft revision of SP 800-38A in December 2026 [17], which clarifies the requirements for initialisation vectors.
- **HMAC.** NIST has drafted SP 800-224 [18] to specify HMAC and has proposed withdrawing FIPS 198-1.
- **Transport and messaging protocols.** TLS 1.3 [19] would hide the message headers that plain HTTP exposes, though not the timing or size of traffic. HPKE [20] is a modern construction for encrypting to a public key, and Messaging Layer Security [21] provides forward secrecy and post-compromise security for messaging, which this project does not.
- **Post-quantum cryptography.** RSA would not resist a large quantum computer. FIPS 203 [22] specifies ML-KEM, a key-encapsulation mechanism designed for that threat.

# 10. Setup Instructions

## 10.1 Common prerequisites

- [uv](https://docs.astral.sh/uv/) installed (it provides a suitable Python). The project was developed and tested on Windows; other systems have not been tested.
- The project source code. Free TCP ports 8000 to 8002.
- No environment variables are required.

```
uv sync
```

`uv sync` creates the virtual environment with the locked versions in `uv.lock`. Runtime dependencies: FastAPI, Uvicorn, Pydantic, httpx, asn1crypto. Development: pytest, Ruff, cryptography (tests only).

## 10.2 A. Certificate Authority

**Initialization** (once; creates keys, the root certificate, instance folders and tokens):

```
uv run cipherlink setup
```

**Configuration:** `data/ca/config.json` (host and port). Options: `setup --identities A B C`, `--ca-port`, `--first-port`, `--force` (start over), and `--data FOLDER` before the command.

**Start:**

```
uv run cipherlink ca
```

Certificate lifetime defaults to 24 hours; `--validity 120` gives two minutes for demonstrating expiry. **Verify:** open http://127.0.0.1:8000, or request `http://127.0.0.1:8000/health`; compare the root fingerprint with the one `setup` printed.

## 10.3 B. Messaging instance A (ahmad)

**Configuration** is written by `setup` to `data/ahmad/config.json`: identity, host, port 8001, `ca_url`, `peers` (name to URL), `enrollment_token`, `session_lifetime`. The trust anchor is `data/ahmad/trusted_ca.crt`.

**Start** (with the CA running):

```
uv run cipherlink instance ahmad
```

**Enrollment** is automatic: the instance generates its key pair, sends the CSR and stores the certificate. **Verify:** open http://127.0.0.1:8001; the header shows *Certificate valid*, and the log shows *Certificate … verified and stored*.

## 10.4 C. Messaging instance B (martin)

Same prerequisites and steps, with configuration in `data/martin/config.json` and port 8002:

```
uv run cipherlink instance martin
```

**Verify:** open http://127.0.0.1:8002; the header shows *Certificate valid*.

## 10.5 D. Running the complete system

Use three terminals in this order: CA, ahmad, martin.

| Service | Address |
|---|---|
| CA | http://127.0.0.1:8000 |
| ahmad | http://127.0.0.1:8001 |
| martin | http://127.0.0.1:8002 |

Alternatively, on Windows, one script starts everything and stops it again when Enter is pressed:

```
.\run_examiner_demo.ps1
```

**Running on two computers** is not provisioned automatically: `setup` writes 127.0.0.1 addresses, and the GUI is deliberately available only from the local machine. It would require copying each instance folder to its computer over a trusted channel and editing `host`, `ca_url` and `peers`. This configuration has not been tested.

Never share the `data` folder: it contains private keys and enrollment tokens. It is excluded from version control.

# 11. Practical Examples

All data in this chapter comes from one evidence run of the real application on 20 December 2026. HTTP traffic of instance *ahmad* to the CA and to *martin* was recorded by a logging proxy placed in front of them; long values are shortened with "…". The raw records are in `docs/report/evidence/`.

## 11.1 Example 1: certificate enrollment

The instance sends its CSR and the HMAC proof, and receives its certificate.

@@capture POST /enroll 201

## 11.2 Example 2: certificate retrieval and verification

Ahmad retrieves Martin's certificate:

@@capture GET /certificates/martin 200

The verification result returned to Ahmad's GUI:

@@result verify_peer

## 11.3 Example 3: key exchange

Ahmad sends the RSA-OAEP-encrypted master secret in `encrypted_key`, with a signature. Martin answers with a key-confirmation value and his own signature. The master secret and derived keys never appear.

@@capture POST /handshake 201

## 11.4 Example 4: sending an encrypted message

Plaintext entered by Ahmad: *Hello Martin, this travelled encrypted over HTTP.* The HTTP request that left Ahmad's instance:

@@capture POST /messages 201

## 11.5 Example 5: receiving and decrypting

Martin's log shows the steps for that handshake and message: certificate verification of the sender, signature verification, decryption of the session key, MAC verification and decryption.

@@file logs_martin.txt

The recovered text appears on Martin's page exactly as typed (Figure 2 shows later messages of the same conversation).

## 11.6 Example 6: expiry and renewal

With 75-second certificates, after waiting for expiry Ahmad sent *Are you still there?*

@@result send_after_expiry

Ahmad's activity log for that attempt:

@@result expiry_activity

After Martin renewed, the same message was delivered (HTTP 201).

# 12. Testing and Verification

## 12.1 Automated test suite

@@file pytest.txt

Lint (`ruff check .`):

@@file ruff.txt

The tests ran with `.venv\Scripts\python.exe -m pytest` (the equivalent of `uv run pytest`).

| Test file | What it verifies |
|---|---|
| `test_public_key.py` | Number theory, key generation, CRT, OAEP, signatures; interoperation with the reference library |
| `test_symmetric_encryption.py` | AES against FIPS 197 and NIST SP 800-38A vectors, round steps, padding |
| `test_integrity.py` | SHA-256 (FIPS 180-4), HMAC (RFC 4231), HKDF (RFC 5869), tamper detection, MAC-before-decrypt |
| `test_certificates.py` | CSR and certificate creation; every verification failure |
| `test_pki.py` | CA initialization, enrollment, retrieval, renewal and their refusals |
| `test_messaging.py` | Handshake, sessions, attacks, error cases, secrecy of traffic, GUI route protection |
| `test_cli.py` | Setup and demonstration commands |
| `test_from_scratch.py` | No cryptographic library in application code |
| `test_integration.py` | Real CA and instance processes over real HTTP, including expiry and CA outage |

## 12.2 Live verification performed for this report

| Check | Result |
|---|---|
| Enrollment of both instances | Both valid on the CA |
| Messages in both directions | Delivered (201) and decrypted |
| Replay, forged tag | 409 `replay_detected`, 401 `integrity_failure` |
| Tampered certificate at the CA | 403 `invalid_signature` on check and on send; works after restore |
| CA stopped | Open session still delivered; new session refused with 503 |
| Peer stopped, then restarted | 503 `peer_unavailable`, then delivered with a new handshake |
| Expiry and renewal | Expired peer refused; delivered after renewal |
| Identity add and remove from the CA routes and the command line | Worked; a message to the added identity was delivered |

## 12.3 Coverage gaps

The identity-management feature (`identity_admin.py`, the CA `/admin` routes and the matching command-line commands) has **no automated tests**; its only evidence is the manual run above. The browser interface is not covered by automated browser tests. Deployment on separate computers was not tested.

@@landscape

# 13. Project Requirements Compliance Matrix

Status values: **Fully Implemented**, **Partially Implemented**, **Not Implemented**, **Not Applicable**. "Run" refers to the evidence run of Section 12.2. Paths are relative to `cipherlink/` unless they start with `tests/`.

@@matrix

## 13.1 Summary of gaps

- **Requirement 31 is only partially met:** an identity added from the CA web page runs inside the CA process (Section 9.3.1).
- Identity management has no automated tests (an addition beyond the specification).
- Not required by the specification, but relevant to a security assessment: no forward secrecy, no revocation, private keys unencrypted at rest, no transport encryption.

@@portrait

# 14. Conclusion

CipherLink implements the workflow of the specification end to end: a separate CA issues, renews and serves X.509 certificates; instances generate their own keys, verify each other's certificates against a pre-installed root, establish AES keys by RSA transport and exchange authenticated, encrypted messages over HTTP, through a graphical interface. RSA, AES, SHA-256, HMAC and HKDF are written in the project. The main deviation found is the optional identity-management feature that hosts new instances inside the CA process. The system is an educational implementation and should not replace audited cryptographic libraries.

# References

1. R. Rivest, A. Shamir and L. Adleman, "A method for obtaining digital signatures and public-key cryptosystems", *Communications of the ACM* 21(2), 1978.
2. IETF RFC 8017, *PKCS #1: RSA Cryptography Specifications Version 2.2*, 2016.
3. M. Bellare and P. Rogaway, "Optimal asymmetric encryption", *EUROCRYPT* 1994.
4. NIST FIPS 197, *Advanced Encryption Standard (AES)*, 2001, updated 2023.
5. NIST SP 800-38A, *Recommendation for Block Cipher Modes of Operation*, 2001.
6. NIST FIPS 180-4, *Secure Hash Standard*, 2015.
7. IETF RFC 2104, *HMAC: Keyed-Hashing for Message Authentication*, 1997, updated by RFC 6151 (2011).
8. IETF RFC 4231, *Identifiers and Test Vectors for HMAC-SHA-224, -256, -384, and -512*, 2005.
9. IETF RFC 5869, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, 2010.
10. H. Krawczyk, "The order of encryption and authentication for protecting communications", *CRYPTO* 2001.
11. IETF RFC 5280, *Internet X.509 Public Key Infrastructure Certificate and CRL Profile*, 2008, with later updates up to RFC 10007 (2026).
12. IETF RFC 2986, *PKCS #10: Certification Request Syntax Specification*, 2000, updated by RFC 5967 (2010).
13. IETF RFC 5652, *Cryptographic Message Syntax* (section 6.3, padding), 2009.
14. NIST SP 800-57 Part 1 Rev. 5, *Recommendation for Key Management: Part 1 - General*, 2020.
15. NIST SP 800-131A Rev. 2, *Transitioning the Use of Cryptographic Algorithms and Key Lengths*, 2019.
16. NIST SP 800-56B Rev. 2, *Recommendation for Pair-Wise Key-Establishment Using Integer Factorization Cryptography*, 2019.
17. NIST SP 800-38A Rev. 1 (Initial Public Draft), *Recommendation for Block Cipher Modes of Operation: Methods and Techniques*, December 2026.
18. NIST SP 800-224 (Initial Public Draft), *Keyed-Hash Message Authentication Code (HMAC)*, 2024.
19. IETF RFC 9846, *The Transport Layer Security (TLS) Protocol Version 1.3*, 2026.
20. IETF RFC 9180, *Hybrid Public Key Encryption*, 2022.
21. IETF RFC 9420, *The Messaging Layer Security (MLS) Protocol*, 2023.
22. NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, 2024.
23. *End-to-End Messaging Application*, official project description.
