# CipherLink Project Documentation

**Secure Communication. Verified Identity.**

A certificate-authenticated, end-to-end encrypted messaging application built on a custom cryptographic implementation and a trusted PKI infrastructure.

## 1. Project overview

CipherLink is an end-to-end messaging application in which two instances exchange messages over HTTP. A separate Certificate Authority (CA) issues X.509 certificates that bind each instance identity to its public key. Before an instance uses a peer's public key, it retrieves and verifies that peer's certificate against a CA root certificate provisioned to the instance in advance.

The project uses Python, RSA-2048, and AES-128. Its RSA, AES, SHA-256, HMAC, HKDF, padding, and authenticated-encryption operations are implemented in the project code. The `asn1crypto` package handles X.509 and CSR encoding and parsing only.

| Project requirement | CipherLink implementation |
|---|---|
| Programming language | Python 3.12 or newer |
| Communication | HTTP between instances and the CA |
| Public-key mechanism | RSA-OAEP transports a random session secret to the certified recipient |
| Message encryption | AES-128-CBC with PKCS#7 padding and a fresh random IV |
| Message integrity | HMAC-SHA-256 over the message header, IV, and ciphertext |
| Certificate format | X.509 v3 certificates and PKCS#10 certificate signing requests |
| Trust | Each instance receives the CA root certificate through initial local configuration |
| Interface | Browser-based CA status page and messaging page for each instance |

## 2. Architecture

The system has one CA service and one messaging instance for each identity. The CA owns its signing key and identity registry. Each instance owns its private key, local certificate, and copy of the trusted CA root. The CA issues and serves certificates but does not receive endpoint private keys or message plaintext.

| Component | Responsibilities |
|---|---|
| Certificate Authority | Creates the root certificate, authorizes enrollment, issues and renews endpoint certificates, and returns public certificates |
| Messaging instance | Generates and stores its private key, enrolls with the CA, verifies peer certificates, establishes sessions, and encrypts or decrypts messages |
| PKI module | Builds and validates CSRs and X.509 certificates |
| Cryptography module | Implements RSA, AES, SHA-256, HMAC, HKDF, padding, and authenticated encryption |
| Browser interfaces | Display CA certificate status and provide a messaging interface for each instance |

The local demonstration uses the CA at `127.0.0.1:8000`, Instance A at `127.0.0.1:8001`, and Instance B at `127.0.0.1:8002`. Instances use HTTP requests to the CA for enrollment, renewal, and certificate retrieval. They use HTTP requests to each other for the handshake and encrypted message delivery.

## 3. Cryptographic implementation

The core cryptographic operations are implemented in `cipherlink/crypto_core/`. Python's integer type supports big-number storage, and Python's `secrets` module supplies operating-system randomness. `asn1crypto` is limited to encoding and parsing ASN.1 certificate and CSR structures.

### RSA-2048

The RSA implementation generates two 1024-bit probable primes using Miller-Rabin testing, forms the modulus, and computes the private exponent with the extended Euclidean algorithm. Public and private modular exponentiation use square-and-multiply. The private operation uses the Chinese Remainder Theorem, blinding, and a result check.

CipherLink uses RSA in two places:

- **Key transport:** RSA-OAEP with SHA-256 and MGF1 wraps the 32-byte session master secret for the recipient. The session identifier is the OAEP label.
- **Digital signatures:** RSA PKCS#1 v1.5 with SHA-256 signs CSRs, handshakes, and certificate-related requests. Signature verification rebuilds and checks the expected encoded digest.

RSA key transport is the selected public-key mechanism. The project does not use Diffie-Hellman.

### AES-128 and padding

The AES implementation builds the S-box from finite-field arithmetic in GF(2^8), expands a 16-byte key into round keys, and implements AES block rounds. CBC mode chains each block to the previous ciphertext block, beginning with a fresh random 16-byte IV for each message. PKCS#7 padding extends plaintext to the AES block size before encryption and is validated during decryption.

### SHA-256, HMAC, and HKDF

SHA-256 is implemented directly from its block schedule, round functions, constants, and padding rules. HMAC-SHA-256 authenticates messages using a key separate from the AES key. Tag comparison processes the full values rather than stopping at the first mismatch.

HKDF-SHA-256 derives three separate keys from each 32-byte master secret:

| Derived key | Length | Purpose |
|---|---:|---|
| Encryption key | 16 bytes | AES-128-CBC |
| Message-authentication key | 32 bytes | HMAC-SHA-256 |
| Key-confirmation key | 32 bytes | Confirms that both endpoints derived the same session secret |

### Authenticated message encryption

CipherLink applies Encrypt-then-MAC. The sender encrypts the padded message with AES-128-CBC, then computes an HMAC-SHA-256 tag over the length-prefixed canonical header, IV, and ciphertext. The header contains the protocol version, session identifier, sender, recipient, and sequence number. The receiver verifies the tag before decrypting and rejects a sequence number that has already been accepted.

## 4. PKI architecture and certificate lifecycle

### Trust anchor and CA

The CA creates an RSA key pair and a self-signed X.509 v3 root certificate. Initial configuration copies the CA root certificate to each instance as its local trust anchor. An instance does not obtain a CA root over the same unauthenticated HTTP connection that it will later use to request certificates.

The CA stores its private signing key and an identity registry. An endpoint's private key remains in that endpoint's local storage. A CSR contains the endpoint identity and public key, signed by the corresponding private key as proof of possession.

### Enrollment

At initialization, an instance checks its local certificate. It enrolls with the CA when no certificate is present and requests renewal when its certificate has expired.

1. The CA administrator registers the identity and creates a one-time enrollment token.
2. The instance generates its RSA key pair locally and constructs a signed PKCS#10 CSR.
3. The instance sends the CSR and an HMAC-SHA-256 proof derived from the token and CSR. It does not send the token or its private key.
4. The CA checks that the identity is authorized, the CSR signature is valid, and the proof matches the registered token.
5. The CA issues an X.509 v3 certificate that binds the identity to the CSR public key and signs it with the CA key.
6. The instance verifies the issued certificate against its trusted root, expected identity, and own public key before storing it.

### Renewal and retrieval

Endpoint certificates are valid for 24 hours. An instance requests renewal at startup or before sending when its certificate has expired. It signs the renewal request with the private key associated with its current certificate. The CA checks the certificate, request signature, timestamp, and that the certificate is the latest one issued for the identity before issuing a replacement.

To establish a new session, an instance requests the peer certificate by identity from the CA. Certificates are public data, but the requesting instance does not trust the response until verification succeeds.

### Certificate verification

The instance checks that the certificate is well formed, chains to its locally provisioned CA root, carries a valid CA signature, names the intended peer, is within its validity period, and has appropriate end-entity key usage and RSA parameters. Any failed check aborts the exchange before session setup or message delivery.

## 5. Key establishment and message flow

### First contact

1. Instance A requests Instance B's certificate and completes the verification checks described above.
2. A creates a random 32-byte master secret and a random 16-byte session identifier.
3. A wraps the master secret with B's certified RSA public key using RSA-OAEP and signs the handshake with A's certified private key.
4. B verifies A's certificate and handshake signature, then decrypts the master secret with B's private key.
5. B derives the session keys and returns a signed response with a key-confirmation HMAC. A verifies both before saving the session.
6. Only after the handshake succeeds does A encrypt and submit the first message.

Each direction uses a separate session and separate keys. A later message in the same direction reuses its session until the session expires or either endpoint closes or invalidates it.

### Sending and receiving a message

The sender creates a canonical header, encrypts the message body with AES-128-CBC using a fresh IV, and computes the HMAC tag. It sends the header, IV, ciphertext, and tag to the recipient with an HTTP POST request. The recipient checks the session and identities, verifies the HMAC before decryption, rejects a repeated sequence number, then decrypts and displays the message.

**Example:** Instance A selects Instance B in the messaging interface and sends a short message. On first contact, A retrieves and verifies B's certificate and completes the handshake before sending. B receives the encrypted HTTP payload, verifies its tag and sequence number, decrypts it, and displays the plaintext in B's messaging page. A reply uses an independent session in the reverse direction.

## 6. Graphical interface

The CA interface displays the root certificate and its fingerprint, registered identities, and certificate state. The messaging interface displays the local identity and certificate status, provides a recipient selector, and shows sent and received messages. It also provides certificate status and recent protocol activity so the user can follow certificate verification, handshake setup, message delivery, or rejection.

The CA interface also lets an administrator add identities, which are provisioned and started through the same enrollment process, or remove identities and their local certificate and key records.

The message body is encrypted before transmission. The HTTP payload carries the protocol header, IV, ciphertext, and authentication tag. Private keys and enrollment tokens are not included in the message payload or the CA status display.

## 7. Error handling, reliability, and security scope

Malformed requests, invalid fields, missing or expired certificates, certificate verification failures, rejected enrollment or renewal, integrity failures, replay attempts, and unavailable services produce error responses with an HTTP status code and a stable error code. The application avoids returning private keys, enrollment tokens, or submitted secret values in error messages.

| HTTP status | Representative cases |
|---|---|
| 400 | Malformed requests, invalid fields, or invalid message data |
| 401 | Message-integrity failure or invalid session/handshake authentication |
| 403 | Rejected enrollment or renewal, or failed certificate verification |
| 404 | Unknown identity or certificate |
| 409 | Replay attempt, expired session, or unknown session |
| 502 / 503 | Certificate retrieval, CA, or peer service unavailable |

Symmetric encryption and authentication protect every message. RSA key generation, certificate operations, and RSA private-key operations occur during initialization, certificate handling, or session establishment rather than for every message body. If the CA is unavailable, an instance cannot start a new session. An already established session can continue until its expiry.

The project uses HTTP as required by the specification and is configured for a local demonstration. HTTP does not provide transport-layer encryption or server authentication. RSA key transport does not provide forward secrecy, and the project does not implement certificate revocation. The custom cryptographic implementation is for study and demonstration.

## 8. Setup and operation

With Python 3.12 or newer and `uv`, install the locked dependencies and initialize the CA and default identities from the project directory:

```powershell
uv sync
uv run cipherlink setup --identities ahmad martin
```

Start the CA and each messaging instance in separate terminals:

```powershell
uv run cipherlink ca
uv run cipherlink instance ahmad
uv run cipherlink instance martin
```

The CA, Instance A, and Instance B pages are at `http://127.0.0.1:8000`, `http://127.0.0.1:8001`, and `http://127.0.0.1:8002`, respectively. Select a recipient, enter a message, and send it.