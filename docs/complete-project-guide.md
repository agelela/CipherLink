# SecureMsg: Complete Project Guide

**Project:** SecureMsg encrypted messaging with a local Certificate Authority  
**Document:** Feature reference, user guide, architecture, and security notes  
**Version:** 1.0  
**Prepared:** 17 December 2026  
**Audience:** Project reviewers, examiners, developers, and operators

> **Educational project.** This guide describes the implementation in this repository. SecureMsg
> is intended for study and demonstration, not for protecting production or high-risk communications.
> The custom cryptography and plain HTTP deployment have important limitations described below.

## Contents

1. [Executive overview](#1-executive-overview)
2. [Feature catalogue](#2-feature-catalogue)
3. [Architecture and request flows](#3-architecture-and-request-flows)
4. [Repository map](#4-repository-map)
5. [Installation and quick start](#5-installation-and-quick-start)
6. [Operating the graphical interface](#6-operating-the-graphical-interface)
7. [Identity and certificate lifecycle](#7-identity-and-certificate-lifecycle)
8. [Message protocol and cryptography](#8-message-protocol-and-cryptography)
9. [HTTP API reference](#9-http-api-reference)
10. [Configuration, files, and data lifecycle](#10-configuration-files-and-data-lifecycle)
11. [Security model and limitations](#11-security-model-and-limitations)
12. [Tests, demonstrations, and benchmarking](#12-tests-demonstrations-and-benchmarking)
13. [Troubleshooting](#13-troubleshooting)
14. [Glossary and related documentation](#14-glossary-and-related-documentation)

## 1. Executive overview

SecureMsg demonstrates how a Certificate Authority (CA), public-key certificates, key exchange,
symmetric encryption, and message authentication work together. A CA service issues an X.509
certificate to each messaging identity. Each endpoint creates and keeps its own private key. Before
using another endpoint's public key, it retrieves that endpoint's certificate from the CA and checks
the certificate against a root certificate that was provisioned locally during setup.

The sender then establishes a directional session by encrypting a random master secret to the
recipient with RSA-OAEP and signing the handshake with the sender's RSA key. HKDF derives separate
encryption, message-authentication, and key-confirmation keys. Message bodies are encrypted with
AES-128-CBC and authenticated with HMAC-SHA-256 in Encrypt-then-MAC order.

The system consists of one CA service and one messaging instance for each identity. For a local
demo, the default addresses are `127.0.0.1:8000` for the CA, `127.0.0.1:8001` for Ahmad, and
`127.0.0.1:8002` for Martin. Every process serves a browser interface or API on its own port.

### Project at a glance

| Area | Implementation |
|---|---|
| Runtime | Python 3.12 or newer, managed with `uv` and `uv.lock` |
| Web services | FastAPI, Pydantic request validation, Uvicorn, and `httpx` |
| Certificate encoding | X.509 v3, PKCS#10 CSR, PEM/DER via `asn1crypto` |
| Public-key algorithm | RSA-2048 by default; OAEP for key transport and PKCS#1 v1.5 for signatures |
| Message protection | AES-128-CBC, PKCS#7, random IV, HMAC-SHA-256 |
| Key derivation | HKDF-SHA-256 |
| Browser UI | Plain HTML, CSS, and JavaScript; no JavaScript build step |
| Local state | JSON, PEM certificates, and PEM private keys under `data/` |
| Verified suite | `uv run pytest`: 334 passed in the run on 17 December 2026 |

## 2. Feature catalogue

### Certificate Authority

- Creates an RSA key pair and a self-signed root certificate.
- Registers identities and generates individual enrollment tokens.
- Accepts signed CSRs and token-bound enrollment proofs.
- Issues and renews X.509 endpoint certificates.
- Serves public certificates and a sanitized status response.
- Presents a CA dashboard with the root certificate, SHA-256 fingerprint, registered identities,
  certificate state, serial, expiration, and enrollment/renewal history.
- Adds identities through the CA web page and launches their instance locally.
- Removes identities through the CA page, unregistering them, deleting their local identity files,
  removing them from peer configuration, and stopping instances that the CA started itself.

### Messaging identities

- Generate their own RSA key pairs on first start and store the private key locally.
- Enroll automatically when their certificate is missing.
- Renew automatically during startup or before sending if the local certificate has expired.
- Allow an operator to request renewal from the instance page.
- Retrieve and fully validate a peer certificate before starting a new session.
- Send and receive encrypted messages over HTTP, keeping message text out of CA requests.
- Maintain separate outbound and inbound session state, sequence counters, and in-memory message
  history.

### Messaging interface

- Shows the local identity, service URL, CA availability, certificate validity, and remaining time.
- Provides a **Talking with** selector to choose the message recipient.
- Shows whether the selected peer appears online and whether the local outbound session is open.
- Offers **Check certificate**, **End session**, and **Renew certificate** actions.
- Sends on Enter; Shift+Enter adds a newline. Messages are limited to 10,000 characters.
- Shows sent and received messages distinctly. Each message can expand **What travelled over HTTP**
  to show its public header fields, IV, ciphertext, and authentication tag.
- Shows a protocol activity timeline, including certificate checks, handshake steps, encryption,
  delivery, and rejection events. The timeline is capped at the latest 300 events and excludes keys.
- Polls the local state API and refreshes recipient lists when CA-side identity changes propagate.

### Identity administration

- Valid names use lowercase letters, digits, hyphens, or underscores, begin with a letter or digit,
  and are at most 32 characters. `ca` is reserved.
- The CA GUI adds an identity, allocates an available local port, provisions its root trust and
  enrollment token, updates existing peer lists, starts the instance, and waits for enrollment.
- The CLI supports local identity creation/removal. CLI-added identities need their instance
  started separately.
- Removing an identity deletes its private key, certificate, config, CA record, and references in
  other peer configurations. Running instances refresh their local peer lists and discard sessions
  associated with removed or changed peers.
- The CA's local administration API is limited to loopback clients and requires a custom GUI header.

### Examiner and developer tools

- `run_examiner_demo.ps1` installs/checks dependencies, creates initial demo data if needed, starts
  the CA and configured identities, opens their pages, writes per-service logs, and stops its
  server process trees when Enter is pressed in the launcher window.
- The launcher accepts `-AddIdentities`, `-RemoveIdentities`, and `-Reset` options.
- `securemsg demo tamper NAME` and `securemsg demo restore NAME` alter/restore a stored certificate
  signature to demonstrate certificate rejection.
- `scripts/attack_demo.py` sends replayed and modified messages without knowing the message keys.
- `scripts/benchmark.py` measures selected cryptographic operation times.
- The test suite includes primitive vectors, PKI/message protocol tests, HTTP tests, integration
  tests that start real services, and checks that application code does not delegate cryptographic
  operations to third-party crypto libraries.

## 3. Architecture and request flows

### Component view

```text
                         +---------------------------+
                         | Certificate Authority    |
                         | securemsg.ca              |
                         | HTTP API + CA dashboard   |
                         | CA key + identity registry|
                         +-------------+-------------+
                                       ^
                         enroll / renew / get cert
                                       |
       +-------------------------------+-------------------------------+
       |                                                               |
+------v----------------+                                 +------------v-----------+
| Instance: ahmad       |   signed handshake +           | Instance: martin      |
| securemsg.instance    |   encrypted messages           | securemsg.instance    |
| own private key       |<------------------------------>| own private key       |
| messaging + browser UI|                                 | messaging + browser UI|
+-----------------------+                                 +-----------------------+
       |                                                               |
       +---------------- local JSON, keys, certificates ---------------+
```

### Application layers

| Layer | Responsibility | Main files |
|---|---|---|
| CLI and process startup | Argument parsing, setup, launching CA/instances, demo commands | `securemsg/cli.py`, `securemsg/__main__.py` |
| Identity administration | Provision/removal, peer config updates, available port selection | `securemsg/identity_admin.py` |
| CA service | HTTP routes, dashboard, in-process identity instance management | `securemsg/ca/app.py`, `securemsg/ca/authority.py` |
| Messaging service | Peer routes, loopback-only browser API, dynamic peer config reload | `securemsg/instance/app.py` |
| Endpoint identity | Local private key, root trust anchor, enrollment, renewal, peer verification | `securemsg/instance/identity.py` |
| Messaging protocol | Handshake, directional sessions, encryption, validation, in-memory history | `securemsg/instance/messaging.py` |
| PKI encoding and validation | CSR and certificate construction, parsing, signature and validity checks | `securemsg/pki/certificates.py` |
| Cryptographic primitives | RSA, AES, SHA-256, HMAC, HKDF, padding, encoding composition | `securemsg/crypto_core/` |
| Browser presentation | CA and instance web interfaces | `securemsg/ca/static/`, `securemsg/instance/static/` |
| Storage | Atomic local writes and best-effort secret file permissions | `securemsg/storage.py` |

`crypto_core` uses Python's standard library and `secrets` for OS-backed randomness. `pki` uses
`asn1crypto` for ASN.1/PEM/DER encoding; RSA signing and verification are performed by this
project's RSA implementation. The `cryptography` package is used only in tests as an independent
reference implementation.

### Process models

In a manual run, each service is an operating-system process: one CA process and one process per
identity. This makes service logs and process ownership straightforward. The examiner launcher uses
this model too. An identity created from the live CA web page is different: its Uvicorn server runs
in a daemon thread inside the CA process. When the CA process exits, that managed instance exits
with it.

The default host is loopback (`127.0.0.1`). The code can be configured with other URLs, but using
plain HTTP across a network exposes metadata and provides no transport-layer confidentiality or
server authentication. A non-loopback deployment needs a separate, carefully designed transport
and security configuration; it is outside this demo's protections.

### Enrollment flow

1. `securemsg setup` creates the CA root and a registry entry/token for each identity.
2. Setup copies `ca.crt` to each identity as `trusted_ca.crt`; this is the out-of-band trust anchor.
3. On startup, an instance generates an RSA key pair if it has none.
4. It constructs a PKCS#10 CSR with its identity and public key and signs it with its private key.
5. It sends the CSR and `HMAC(token, enrollment-domain || CSR)` to `POST /enroll`. The token itself
   is never sent.
6. The CA verifies the CSR proof of possession, identity registration, and token proof. It issues a
   certificate signed by the CA key.
7. The instance verifies the returned certificate against its local root, identity, and own public
   key before saving it.

### First-message flow

1. The sender validates its own certificate, renewing if expired.
2. It requests the recipient certificate from the CA and checks the chain signature, identity,
   key usage, RSA key parameters, and validity period.
3. It generates a 32-byte random master secret and a 16-byte random session identifier.
4. It wraps the secret to the recipient with RSA-OAEP (the session identifier is the OAEP label),
   and signs the canonical handshake with its certified private key.
5. The recipient validates the sender certificate and handshake, decrypts the master secret,
   derives session keys, and returns a signed key-confirmation response.
6. The sender validates the response signature and confirmation MAC, derives the same keys, and
   saves its outbound session.
7. The sender encrypts and authenticates the message and POSTs it to the recipient.

Later messages reuse that outbound session until it expires, a certificate expires, the peer is
removed/changed, the receiver reports that the session is gone, or the user ends the session. The
reverse direction uses an independent handshake and independent keys.

### Message flow

The cleartext header is canonical JSON containing protocol version, session ID, sender, recipient,
and sequence number. A fresh 16-byte IV is generated. The UTF-8 plaintext is PKCS#7 padded and
encrypted with AES-128-CBC. The authentication tag is HMAC-SHA-256 over the length-prefixed header,
IV, and ciphertext. The receiver:

1. Finds an active inbound session and checks sender/recipient against it.
2. Checks the HMAC in constant-time before attempting decryption.
3. Rejects a sequence number that is not greater than the last accepted value.
4. Decrypts, validates padding, decodes UTF-8, records the message in memory, and returns delivery.

## 4. Repository map

| Path | Purpose |
|---|---|
| `securemsg/cli.py` | `setup`, `ca`, `instance`, `identity add/remove`, and `demo` commands |
| `securemsg/identity_admin.py` | Local identity provisioning, removal, and peer config maintenance |
| `securemsg/storage.py` | JSON/text reads, atomic replacement writes, permission restriction |
| `securemsg/errors.py` | Safe API error schema and FastAPI exception handlers |
| `securemsg/ca/authority.py` | CA key, registry, authorization, certificate issue/renew/retrieve |
| `securemsg/ca/app.py` | CA HTTP API, status view, and managed instances for GUI additions |
| `securemsg/ca/static/index.html` | CA dashboard and its browser-side logic/styles |
| `securemsg/instance/identity.py` | Local key/certificate state, enrollment, renewal, certificate verification |
| `securemsg/instance/messaging.py` | Handshake, sessions, authenticated encryption, replay handling, history |
| `securemsg/instance/app.py` | Peer HTTP API, local UI API, request models, dynamic config refresh |
| `securemsg/instance/static/` | Instance message interface, JavaScript behavior, responsive styles |
| `securemsg/pki/certificates.py` | X.509 and CSR encoding, parsing, issuance, and verification |
| `securemsg/crypto_core/mathematical_operations.py` | GCD, inverse, modular exponentiation, primality and prime generation |
| `securemsg/crypto_core/rsa.py` | RSA keys, CRT/blinding, OAEP, signatures |
| `securemsg/crypto_core/aes.py` | AES-128 block cipher, key expansion, CBC mode |
| `securemsg/crypto_core/padding.py` | PKCS#7 padding and validation |
| `securemsg/crypto_core/sha256.py` | SHA-256 compression and digest |
| `securemsg/crypto_core/integrity.py` | HMAC-SHA-256 and constant-time byte comparison |
| `securemsg/crypto_core/key_derivation.py` | HKDF-SHA-256 and session key separation |
| `securemsg/crypto_core/authenticated_encryption.py` | AES-CBC + HMAC Encrypt-then-MAC composition |
| `scripts/attack_demo.py` | Demonstrates replay and tampering against a running instance |
| `scripts/benchmark.py` | Measures selected crypto operation times |
| `tests/` | Unit, protocol, security-property, API, and real-process integration tests |
| `docs/` | Architecture, crypto, PKI, API, demonstration, and traceability references |
| `run_examiner_demo.ps1` | One-command Windows demo setup, startup, browser launch, and cleanup |

## 5. Installation and quick start

### Prerequisites

- Windows PowerShell for the examiner launcher; the Python CLI also runs on supported Python
  platforms.
- Python 3.12 or newer. `uv` can manage Python and the project environment; install it from
  [docs.astral.sh/uv](https://docs.astral.sh/uv/).
- A browser for the CA and instance pages.
- Free localhost ports. Defaults are 8000 for the CA and 8001 onward for instances.

### One-command Windows demo

From the project folder:

```powershell
.\run_examiner_demo.ps1
```

The script runs `uv sync`, creates demo data on first use if needed, starts the CA and every
registered messaging instance, waits for health checks, creates timestamped service logs under
`data/.examiner-logs/`, and opens the CA and identity pages. The window stays open at the prompt
**Demo is running. Press Enter here to stop all services**. Press Enter there to stop the service
process trees started by the launcher. Instances added through the CA page are served by the CA
process and end with it.

Supported launcher examples:

```powershell
.\run_examiner_demo.ps1 -AddIdentities @('sara', 'layla')
.\run_examiner_demo.ps1 -RemoveIdentities @('martin')
.\run_examiner_demo.ps1 -Reset
```

Add/remove lists are applied before the services start. The script rejects invalid or duplicate
names, overlapping add/remove requests, and a result with no remaining identities. `-Reset`
recreates the generated demo data and deletes its prior contents only when the setup marker is
present. Treat reset as destructive to the project's local CA, identity keys, and certificates.

### Manual startup in separate terminals

```powershell
uv sync
uv run securemsg setup
uv run securemsg ca
uv run securemsg instance ahmad
uv run securemsg instance martin
```

Run each service command in its own terminal after setup. Open:

| Page | Default address |
|---|---|
| CA dashboard | `http://127.0.0.1:8000` |
| Ahmad messaging page | `http://127.0.0.1:8001` |
| Martin messaging page | `http://127.0.0.1:8002` |

The first startup generates endpoint keys and enrolls certificates. The key-generation step may
take a few seconds. To stop manually launched services, press Ctrl+C in each service terminal.

### Setup options

```powershell
uv run securemsg setup --identities alice bob carol
uv run securemsg setup --ca-port 8100 --first-port 8101
uv run securemsg setup --force
```

`setup` defaults to identities `ahmad martin`, CA port 8000, and first instance port 8001. It
creates a CA config, a CA root and registry, per-identity configs, per-identity enrollment tokens,
and a copy of the root certificate in each identity folder. `--force` refuses to delete a data
folder that lacks the marker created by this tool.

## 6. Operating the graphical interface

### CA dashboard

The CA page is a public status view on the local machine. It shows:

- The root CA's name, serial, RSA key size, expiration date, and SHA-256 fingerprint.
- A copy-fingerprint button so the CA-page value can be compared with setup output.
- A table of registered identities with certificate state, serial, expiration, and issuance history.
- An add-identity form and per-identity removal action.

Adding from the page registers a name, creates its local configuration and token, copies the trusted
root, adds the new endpoint to every current peer list, starts its Uvicorn server inside the CA
process, and waits for a valid certificate before returning its URL. If startup fails, the CA route
attempts to undo the new registration and files. Removal updates the remaining peer lists and
unregisters the identity; it stops a service only if the CA process itself manages that service.

The dashboard's status API omits private keys and enrollment tokens. Identity-management requests
are separate protected routes and are accepted only from loopback with the expected custom header.

### Instance messaging page

1. Open one instance page for each person.
2. Use **Talking with** to select a recipient. The adjacent indicator shows whether the peer's
   health endpoint responds.
3. Use **Check certificate** to fetch and validate the selected peer's certificate without sending
   a message.
4. Type a message and press Enter or click **Send**. Shift+Enter inserts a newline.
5. On first contact, the sender validates the recipient certificate, establishes a session, and
   sends only after the checks succeed. The receiver page polls state and shows the decrypted text.
6. Expand **What travelled over HTTP** to inspect the wire payload. It contains metadata, IV,
   ciphertext, and HMAC tag. The display does not include the message body in the network payload.
7. Use **End session** to discard the local outbound session for that selected peer. The next send
   begins a fresh certificate check and handshake.
8. Use **Renew certificate** to request renewal manually. Renewal also runs automatically at
   startup and before sending when the local certificate is expired.

The **Your certificate** panel reports local certificate state and details. **What's happening**
lists recent protocol activity in chronological order. Errors are shown with stable machine codes
and messages designed to avoid returning keys, tokens, or submitted secret values.

## 7. Identity and certificate lifecycle

### Add an identity through the CA page

1. Open the CA dashboard and enter a valid lowercase identity name.
2. The CA-side admin helper validates the name, registry, existing identity configuration, and
   filesystem paths.
3. It finds an available local port, registers a random enrollment token, creates the identity
   directory and `config.json`, provisions the root certificate, and updates existing peer configs.
4. The CA starts a Uvicorn server for the new identity in a daemon thread and waits up to 45 seconds
   for health and a valid enrolled certificate.
5. The page reports the new instance URL. Existing instance pages refresh their peer dropdowns.

### Add or remove with the CLI

```powershell
uv run securemsg identity add sara
uv run securemsg identity remove martin
```

CLI addition authorizes and provisions the endpoint but does not start it. Start it with
`uv run securemsg instance sara`. CLI removal deletes the identity files and updates all other
configs, but does not terminate an independently launched terminal process. That process detects
the missing/replaced configuration on its next request and responds as a removed identity; stop
the OS process separately.

### Enrollment details

The CA generates a random one-time token at identity registration. The token exists in the CA
registry and in the endpoint's local config; it is not transmitted. The endpoint computes:

```text
proof = HMAC-SHA-256(token, "securemsg-enroll-v1\n" || CSR)
```

The CA verifies the CSR's signature as proof that the requester controls the corresponding private
key, validates the requested identity and public key, checks the token proof in constant time, and
issues the certificate. Unknown identity and incorrect token return the same authorization error.
Repeating the same CSR with the same key after a lost response returns the existing certificate;
the token cannot enroll a different key once the identity has a certificate.

### Renewal details

The endpoint creates a fresh CSR and signs a domain-separated value containing the timestamp, hash
of the current certificate, and CSR. The CA checks that the timestamp is within 120 seconds, the
presented certificate is genuine and belongs to the identity, the signature proves possession of
the certificate key, and the certificate is the latest one issued to that identity. It issues a new
certificate with a new serial. The default endpoint key is reused, though the CSR can carry a new
public key.

The default endpoint certificate is valid for 24 hours. A CA started with `--validity SECONDS`
uses that lifetime instead, capped by the root certificate's own expiration. Certificates start
30 seconds before issuance time to allow small clock skew. Renewal requests allow 120 seconds of
clock difference; handshakes allow 60 seconds. The self-signed root certificate defaults to a
10-year lifetime.

### Certificate checks

Before returning a peer public key to the messaging layer, verification checks:

1. The local trust anchor parses, is self-signed, and has not expired.
2. The endpoint certificate parses strictly as DER inside its PEM envelope.
3. The issuer matches the trusted root and the root signature verifies.
4. The certificate is an end-entity certificate with `digitalSignature` and `keyEncipherment` use;
   unsupported critical extensions are rejected.
5. The public key is RSA with an accepted 2048-4096-bit modulus and exponent 65537.
6. The certificate identity matches the expected recipient/sender.
7. The current time is within the certificate validity period.

A failure aborts the handshake before the new session secret is sent. The CA serves certificates
without authentication because certificates are public; each instance decides whether to trust a
returned certificate by verifying it locally.

### Removal and runtime refresh

Removal deletes the name from the CA registry and removes the endpoint config, private key, and
certificate files. Remaining identity configs have the peer URL removed. Instances reload their
local config during health, state, send, and peer-facing requests; they update dropdown data and
clear sessions for removed or changed peers. A removed instance responds with `410
identity_removed`. Message history and sessions are process memory and are not archived as part of
removal.

## 8. Message protocol and cryptography

### Handshake contents

The version-1 handshake includes:

| Field | Meaning |
|---|---|
| `version` | Protocol version, currently 1 |
| `session_id` | 16 random bytes, encoded as 32 lowercase hexadecimal characters |
| `sender`, `recipient` | Claimed identities, checked against the certificate and local config |
| `timestamp` | Unix time, checked against a 60-second difference allowance |
| `sender_fingerprint` | SHA-256 fingerprint of the sender's certificate |
| `recipient_fingerprint` | Fingerprint of the recipient certificate used for this handshake |
| `encrypted_key` | Base64-encoded RSA-OAEP wrapping of the 32-byte master secret |
| `signature` | Base64-encoded RSA signature over the canonical handshake fields |

The canonical encoding is JSON with sorted keys and compact separators. A domain string prefixes
the signed handshake bytes. The recipient checks that the sender certificate fetched from the CA
matches the fingerprint, verifies the sender signature, checks its own fingerprint, rejects a
recently seen session ID, decrypts the key, and signs/confirms the accepted transcript. The
initiator validates both the response signature and key-confirmation HMAC before storing the
session.

### Key derivation and directional sessions

Each handshake starts with a new random 32-byte master secret. HKDF-SHA-256 uses the session ID as
salt and a fixed protocol context to derive 80 bytes:

| Length | Purpose |
|---:|---|
| 16 bytes | AES-128 encryption key |
| 32 bytes | HMAC-SHA-256 message key |
| 32 bytes | Handshake key-confirmation key |

Only the two sides of a session hold these keys. A-to-B and B-to-A use separate handshakes,
master secrets, session identifiers, and derived keys.

### Per-message protection

```text
header = canonical(version, session_id, sender, recipient, sequence_number)
iv, ciphertext = AES-128-CBC(encryption_key, random_16_byte_iv, PKCS7(UTF8(text)))
tag = HMAC-SHA-256(mac_key, uint64_be(len(header)) || header || iv || ciphertext)
```

The clear header is authenticated as associated data. The IV is unique at random for each message.
The receiver checks the MAC before decrypting, then checks the sequence number and padding. The
message is recorded in volatile process memory only after successful authentication and decoding.

### Custom cryptographic implementation

| Primitive/file | Role and implementation notes |
|---|---|
| `mathematical_operations.py` | GCD, extended Euclid, modular inverse, square-and-multiply, Miller-Rabin, prime generation |
| `rsa.py` | RSA key generation and operations, CRT private operation, blinding, fault check, OAEP/MGF1, SHA-256 PKCS#1 v1.5 signatures |
| `sha256.py` | SHA-256 implementation following FIPS 180-4 |
| `integrity.py` | HMAC-SHA-256 per RFC 2104 and constant-time comparison |
| `key_derivation.py` | HKDF-SHA-256 per RFC 5869 with separate output regions |
| `aes.py` | AES-128 key schedule and block rounds; S-box calculated from its definition; CBC mode |
| `padding.py` | PKCS#7 padding and full padding validation |
| `authenticated_encryption.py` | Encrypt-then-MAC composition; authenticates before decryption |

The RSA private operation uses CRT for speed, blinds the input, and checks the result by applying
the public operation before returning it. OAEP decryption maps failures to a common RSA error to
avoid exposing which padding check failed. Signatures use PKCS#1 v1.5 with SHA-256 because the
project's certificate format identifies this signature algorithm.

Python's big-integer `int`, the `secrets` operating-system random source, and ASN.1 encoding
support are used. Application cryptographic operations are not delegated to `hashlib`, `hmac`,
OpenSSL, or `cryptography`; tests use independent libraries for comparison.

## 9. HTTP API reference

All service bodies and responses are JSON. Binary values use Base64 unless identified as hex.
Errors have the form:

```json
{"error":{"code":"certificate_expired","message":"..."}}
```

Malformed bodies return `400 malformed_request` and name invalid field paths without echoing the
submitted values. Unexpected server errors return `500 internal_error` without internal exception
details.

### CA public API

| Method/path | Purpose | Normal result |
|---|---|---|
| `GET /health` | CA liveness | `200` service status |
| `POST /enroll` | Submit `{csr, proof}` | `201` issued, `200` same-request retry |
| `POST /renew` | Submit `{csr, certificate, timestamp, signature}` | `201` new certificate |
| `GET /certificates/{identity}` | Retrieve the current public certificate | `200` certificate |
| `GET /status` | Public root/identity status without tokens or private keys | `200` status object |
| `GET /` | CA status dashboard | HTML |

### CA local administration API

These routes require a loopback TCP client, a loopback Host, and `X-SecureMsg-UI: 1`.

| Method/path | Body | Purpose |
|---|---|---|
| `POST /admin/identities` | `{"identity":"sara"}` | Register, provision, start, and wait for an identity |
| `DELETE /admin/identities/{identity}` | none | Remove identity and its local files |

Typical administration errors use `400 invalid_identity`, `409 identity_management_failed`,
`503 instance_start_failed`, `503 instance_stop_failed`, or `500 ca_storage_error`.

### Peer-facing instance API

| Method/path | Purpose |
|---|---|
| `GET /health` | Liveness and current identity; returns 410 if removed |
| `GET /identity` | Public identity name |
| `GET /certificate/status` | Local certificate state and public fields |
| `POST /handshake` | Authenticated RSA-OAEP session setup |
| `POST /messages` | Authenticated encrypted message delivery |

`POST /handshake` accepts the fields listed in [Handshake contents](#handshake-contents) and
returns `201` with `session_id`, a confirmation MAC, and a responder signature. Representative
errors include `400 malformed_request`, `400 wrong_recipient`, `401 stale_handshake`,
`401 certificate_not_found`, `401 certificate_mismatch`, `401 invalid_handshake_signature`,
`403` certificate-verification codes, `409 replay_detected`, `502 certificate_retrieval_failed`,
and `503 ca_unavailable`.

`POST /messages` accepts `version`, `session_id`, `sender`, `recipient`, `seq`, `iv`, `ciphertext`,
and `tag`, then returns `201 {"status":"delivered","seq":...}`. Representative errors are
`400 malformed_request`, `400 decryption_failed`, `401 integrity_failure`, `401 session_mismatch`,
`409 unknown_session`, `409 session_expired`, and `409 replay_detected`.

### Local instance GUI API

The root page and `/ui/api/*` routes are loopback-only. They require a loopback client and Host;
POST requests additionally require `X-SecureMsg-UI: 1`. The header blocks ordinary cross-site
HTML form requests; it is not a replacement for authentication on a remote deployment.

| Method/path | Body | Purpose |
|---|---|---|
| `GET /` | none | Serve the instance browser interface |
| `GET /ui/api/state` | none | Local identity, CA status, certificate, peers, sessions, messages, activity |
| `POST /ui/api/send` | `{"recipient":"martin","text":"..."}` | Send a message; up to 10,000 characters |
| `POST /ui/api/renew` | `{}` | Renew or enroll the local identity |
| `POST /ui/api/verify` | `{"peer":"martin"}` | Retrieve and validate a peer certificate |
| `POST /ui/api/end-session` | `{"peer":"martin"}` | Discard this endpoint's outbound session |

The UI API returns plaintext message history to the same local machine because it renders the
conversation. Keep it bound to loopback and do not expose it through a public reverse proxy.

## 10. Configuration, files, and data lifecycle

### Generated directory layout

```text
data/
  .securemsg-data
  ca/
    ca.key                 # CA private key
    ca.crt                 # self-signed root certificate
    config.json            # CA host and port
    registry.json          # identity tokens, certificates, issue history
  ahmad/
    config.json            # endpoint URL, peers, CA URL, enrollment token, session lifetime
    trusted_ca.crt          # provisioned root trust anchor
    private.key             # generated by endpoint at first start
    certificate.crt         # issued endpoint certificate
  martin/
    ...
  .examiner-logs/
    YYYYMMDD-HHMMSS/
      ca.stdout.log
      ca.stderr.log
      ahmad.stdout.log
      ahmad.stderr.log
```

The private key is generated by its identity process; the CA receives a CSR containing only its
public key. Storage writes use a temporary sibling file and atomic replace. Secret-file permissions
are restricted on a best-effort basis (`icacls` on Windows, mode 0600 on POSIX). This is not
encryption at rest. Protect the account and filesystem that hold `data/`.

`data/` is excluded from Git. Do not commit local keys, tokens, registry state, or log files.
The CA registry includes sensitive enrollment tokens and should be treated as secret even though
its certificate history is public.

### Endpoint config fields

Each `config.json` contains `identity`, `host`, `port`, `ca_url`, a `peers` mapping from identity
name to base URL, `enrollment_token`, and optional `session_lifetime` (default 600 seconds).
The generated service host defaults to `127.0.0.1`. Existing instance processes reload changes to
their peer mapping and clear sessions for endpoints whose URL changes or disappears.

### Persistence boundaries

CA registry, root/endpoint certificates, private keys, trust anchors, and configs are stored on
disk. The messaging session keys, sequence counters, replay cache, protocol activity (up to 300
events), and plaintext message history are held in process memory. Restarting an instance clears
sessions and message history. The next send performs a new handshake. The CA certificate issuance
history persists in `registry.json`.

## 11. Security model and limitations

### What the design protects

- Endpoint private keys remain on their own endpoint; the CA does not receive endpoint private keys.
- A peer public key is used only after certificate validation against the provisioned root.
- The signed handshake binds participants, certificate fingerprints, timestamp, session identifier,
  and wrapped master secret.
- Key confirmation verifies that both sides derived the same session material.
- Messages are authenticated before decryption; modified ciphertext/IV/header and replays are
  rejected.
- Error responses and activity entries are designed not to print private key material or enrollment
  tokens.
- The browser-facing APIs that can read plaintext or administer identities are restricted to
  loopback and use a custom request header for POST actions.

### What it does not protect

- **Transport metadata:** HTTP observers can see IP/port pairs, timing, message sizes, endpoint
  reachability, certificate requests, and public certificates.
- **Compromised endpoint or local account:** an endpoint can access its own plaintext and private key.
- **Compromised CA or trust provisioning:** the CA key can issue impersonating certificates; a
  replaced `trusted_ca.crt` changes the local trust root.
- **Forward secrecy:** RSA key transport means recorded sessions may be decrypted if an endpoint
  private key is stolen later.
- **Certificate revocation:** there is no CRL/OCSP. A compromised certificate remains valid until
  expiration or local administrative removal.
- **Constant-time execution:** the pure-Python cryptographic implementation is not fully constant
  time. Blinding and constant-time MAC comparison reduce specific risks but do not eliminate them.
- **Encrypted storage:** private keys and tokens are stored unencrypted; filesystem permissions
  are the only local protection.
- **Durable messages:** message history and sessions are volatile and are lost on process restart.
- **Availability controls:** there is no rate limiting or multi-CA redundancy. A CA outage blocks
  new sessions, while a valid existing session can continue until expiry.
- **Production hardening:** the project has one root CA, RSA only, local enrollment administration,
  no intermediates, no transport TLS, and no formal security audit.

### Trust and deployment assumptions

The root certificate must be provisioned correctly during setup. Operators should compare its
SHA-256 fingerprint through a trusted channel. The demo's loopback binding limits remote access on
the local machine; it does not make the protocol suitable for public-network deployment. Do not
change service hosts to `0.0.0.0` and assume the local-only browser protection also protects peer
routes. Peer routes are intended for protocol traffic and do not add TLS.

## 12. Tests, demonstrations, and benchmarking

### Run the test suite

```powershell
uv run pytest
```

The suite covers:

| Test group | Coverage |
|---|---|
| `test_public_key.py` | RSA key mathematics, OAEP, signatures, malformed inputs, independent interoperability |
| `test_symmetric_encryption.py` | AES FIPS vectors, CBC vectors, padding, random IVs, round trips |
| `test_integrity.py` | SHA-256, HMAC, HKDF, Encrypt-then-MAC ordering, tamper rejection |
| `test_certificates.py` | CSR, X.509 fields/signatures, trust/identity/key-usage and validity checks |
| `test_pki.py` | Enrollment, authorization, renewals, retrieval, CA status and malformed requests |
| `test_messaging.py` | Sessions, two-way messaging, certificates, handshakes, replay/tamper, GUI API controls |
| `test_cli.py` | Setup safety and certificate-tamper helpers |
| `test_from_scratch.py` | Ensures application cryptographic operations are implemented in project code |
| `test_integration.py` | Real-process HTTP flow, GUI serving, restarts, expiry, CA outages and delivery |

The complete run collected 334 tests and passed all 334 on 17 December 2026 in 95.34 seconds.
Runtime can vary because some integration cases wait for real certificate expiration.

### Demonstrate certificate tampering

With the CA and instances running and Martin enrolled:

```powershell
uv run securemsg demo tamper martin
```

Then use Ahmad's **Check certificate** action or try to send. The certificate signature should
fail verification. Restore it with:

```powershell
uv run securemsg demo restore martin
```

The demo command changes the CA's stored registry certificate temporarily and saves a backup under
the CA data folder. Restore the certificate before continuing. Do not edit a real CA registry.

### Attack and benchmark scripts

```powershell
uv run python scripts/attack_demo.py 8002
uv run python scripts/benchmark.py
```

The attack demonstration targets an instance port and uses observable protocol data to attempt
replay/tampering; it does not require private keys. The benchmark is informational and is not a
security proof or a performance guarantee.

### Lint

```powershell
uv run ruff check .
```

## 13. Troubleshooting

| Symptom | Likely cause and response |
|---|---|
| `uv` is not found | Install `uv`, reopen PowerShell, and confirm `uv --version`. |
| `No CA found` | Run `uv run securemsg setup` from the repository. |
| Setup says data already exists | Inspect the data folder. Use `--force` only for the generated demo folder with its marker. |
| Service cannot bind to a port | Stop the process using the port or choose different `--ca-port` / `--first-port` values before setup. |
| Identity config is missing | Recreate it with local identity administration; avoid hand-editing tokens or registry data. |
| `ca_unavailable` | Start the CA or check its URL/config. New sessions require a reachable CA. |
| `certificate_not_found` | The CA has no issued certificate for that identity; ensure the instance has started and enrolled. |
| `certificate_expired` | Renew the peer certificate from its instance page; sending will not trust an expired peer certificate. |
| `invalid_signature` or `certificate_mismatch` | Stop sending. Check the CA record and local root fingerprint; restore only known demo tampering. |
| `unknown_session` | The receiver restarted or lost the session. The sender retries by establishing a new handshake. |
| Browser shows a stale interface | Restart the correct service from this checkout and reload the matching localhost port. |
| Launcher still reports a process | Read the warning's process/PID and timestamped stderr log; the launcher names only processes it tracked. |

## 14. Glossary and related documentation

| Term | Meaning in SecureMsg |
|---|---|
| CA | Certificate Authority that registers identities and signs endpoint certificates |
| CSR | PKCS#10 Certificate Signing Request containing identity and public key, signed by endpoint |
| Trust anchor | CA root certificate copied into each endpoint's `trusted_ca.crt` during setup |
| Fingerprint | SHA-256 digest of certificate DER, shown for identification/comparison |
| Enrollment token | Per-identity secret that authorizes initial certificate enrollment |
| Handshake | Signed RSA-OAEP session key transport plus responder confirmation |
| Session | Directional set of AES/HMAC keys and a sequence counter held in memory |
| Encrypt-then-MAC | Encrypt first, then authenticate the header, IV, and ciphertext; verify MAC before decrypting |
| Replay | Reuse of a previously accepted handshake or message sequence |
| Forward secrecy | Property that later compromise of long-term keys does not reveal past session keys; SecureMsg does not provide it |

Companion references in this repository:

- `docs/architecture.md` - sequence and deployment diagrams.
- `docs/cryptography.md` - algorithms and their test vectors in depth.
- `docs/pki.md` - detailed CA, CSR, certificate, and trust procedures.
- `docs/api.md` - request and response examples and error codes.
- `docs/demonstration.md` - examiner walkthrough and suggested observations.
- `docs/requirements-traceability.md` - mapping from assignment requirements to implementation/tests.
- `docs/implementation-plan.md` - recorded design and implementation decisions.

The project manifest is `pyproject.toml`; `uv.lock` records resolved dependency versions. The
application's public API is documented in `docs/api.md`; this guide is a unified operator and
architecture reference, not a substitute for reading the implementation when auditing it.
