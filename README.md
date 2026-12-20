# CipherLink

**Secure Communication. Verified Identity.**

A certificate-authenticated, end-to-end encrypted messaging application built on a custom cryptographic implementation and a trusted PKI infrastructure.

A university cryptography project. Two messaging instances exchange encrypted messages over
HTTP. A separate Certificate Authority (CA) vouches for each instance's public key with an
X.509 certificate. **RSA-2048**, **AES-128**, **SHA-256**, **HMAC** and **HKDF** are all
implemented from scratch in this repository.

> This is an educational implementation. It is written to be read and explained, not to
> replace audited cryptographic libraries. See [Known limitations](#known-limitations).

## Contents

1. [Overview](#1-overview) · 2. [Architecture](#2-architecture) · 3. [Technologies](#3-technologies)
4. [Algorithms and why](#4-algorithms-and-why) · 5. [What is from scratch](#5-what-is-implemented-from-scratch)
6. [PKI](#6-pki-in-this-project) · 7. [Message flow](#7-how-a-message-travels)
8. [HTTP](#8-http-communication) · 9. [Security](#9-security-considerations)
10. [Known limitations](#known-limitations) · 11. [Install](#installation) · 12. [Configure](#configuration)
13. [Run](#running-the-system) · 14. [GUI](#using-the-graphical-interface) · 15. [Tests](#running-the-tests)
16. [Troubleshooting](#troubleshooting)

More detail: [architecture](docs/architecture.md) ·
[cryptography](docs/cryptography.md) · [PKI](docs/pki.md) · [HTTP API](docs/api.md) ·
[demonstration script](docs/demonstration.md) ·
[requirements traceability](docs/requirements-traceability.md) ·
[design decisions](docs/implementation-plan.md) ·
[complete project guide (PDF)](output/pdf/CipherLink-Project-Guide.pdf) ·
[examiner presentation (PowerPoint)](output/presentations/CipherLink-Examiner-Presentation.pptx) ·
[editable guide source](docs/complete-project-guide.md)

## 1. Overview

**Objective.** Show how public-key cryptography, symmetric encryption, digital certificates and a
trusted third party combine into secure messaging, following `Project.pdf`.

| Part | Role |
|---|---|
| **Certificate Authority** | Separate service. Holds its own key pair, enrolls identities, issues, renews and serves certificates. Never sees a private key or a message. |
| **Instance** (e.g. `ahmad`, `martin`) | Generates its own key pair, obtains a certificate, verifies peers' certificates, establishes a session key, sends and receives encrypted messages. Has a web GUI. |

The core idea: before Ahmad uses Martin's public key, she asks the CA for Martin's certificate and
checks the CA's signature, the validity period and that it really names Martin. Only then does
she encrypt a session key to it.

## 2. Architecture

```
                       trusted root certificate copied in during `setup`
              ┌──────────────────────────────────────────────────────────┐
              ▼                                                          ▼
      ┌──────────────┐   POST /enroll, /renew          ┌──────────────────────────┐
      │   Instance   │ ───────────────────────────────▶│  Certificate Authority   │
      │    ahmad     │   GET /certificates/martin         │  :8000   (own key pair)  │
      │   :8001      │ ◀───────────────────────────────│  registry of identities  │
      └──────┬───────┘                                 └──────────────────────────┘
             │  POST /handshake  (signed, RSA-OAEP wrapped key)    ▲
             │  POST /messages   (AES-128-CBC + HMAC-SHA-256)      │ same calls
             ▼                                                     │
      ┌──────────────┐ ────────────────────────────────────────────┘
      │   Instance   │
      │     martin      │
      │   :8002      │
      └──────────────┘
```

See [docs/architecture.md](docs/architecture.md) for component, deployment and sequence diagrams.

```
cipherlink/
  crypto_core/   rsa, aes, sha256, integrity (HMAC), key_derivation (HKDF), padding,
                 authenticated_encryption, mathematical_operations
  pki/           X.509 + CSR building, parsing and verification
  ca/            CA logic (authority.py), HTTP API (app.py), status page (static/)
  instance/      identity.py (own certificate lifecycle, peer certificate checks),
                 messaging.py (handshake, sessions, messages), app.py (HTTP + GUI API), static/ (GUI)
  cli.py         setup | ca | instance | demo
tests/           unit, protocol, HTTP, real-process integration, and "from scratch" guard tests
docs/            documentation
```

## 3. Technologies

| Technology | Used for | Why |
|---|---|---|
| Python 3.12+ (developed and tested on 3.15.0) | everything | allowed by the PDF; built-in big integers |
| FastAPI + Pydantic + Uvicorn | HTTP services and request validation | validation and error handling are declarative |
| httpx | outgoing HTTP | clear timeout and error types |
| asn1crypto | DER/PEM encoding of X.509 and CSRs **only** | allowed by the PDF; contains no signing code |
| HTML, CSS, JavaScript | GUI | no build step |
| pytest, Ruff | tests, lint | |
| `cryptography` (tests only) | independent cross-check of our RSA and certificates | never imported by the application |
| uv | environment and lock file | one-command install |

Choices are explained in [docs/implementation-plan.md](docs/implementation-plan.md).

## 4. Algorithms and why

- **Public key: RSA-2048.** One primitive covers certificate signatures, CSR proof-of-possession
  and key transport. Diffie-Hellman cannot sign, so it would have needed a second algorithm.
- **Symmetric: AES-128** in CBC mode, PKCS#7 padding, random IV per message, with
  **HMAC-SHA-256 in Encrypt-then-MAC** order. AES alone gives no integrity, and the PDF requires it.
  DES (56-bit effective key) was rejected as too weak.
- **Key establishment: RSA-OAEP key transport**, authenticated by a signature. This is *not*
  Diffie-Hellman and gives no forward secrecy (see limitations).
- **Derivation: HKDF-SHA-256** splits one 32-byte master secret into separate encryption,
  authentication and confirmation keys.

## 5. What is implemented from scratch

| Component | File |
|---|---|
| gcd, extended gcd, modular inverse, square-and-multiply, Miller-Rabin, prime generation | `crypto_core/mathematical_operations.py` |
| RSA key generation, CRT private operation with blinding, OAEP, PKCS#1 v1.5 signatures | `crypto_core/rsa.py` |
| AES-128 (S-box computed from its definition, key schedule, rounds, CBC) | `crypto_core/aes.py` |
| PKCS#7 padding | `crypto_core/padding.py` |
| SHA-256 (FIPS 180-4) | `crypto_core/sha256.py` |
| HMAC-SHA-256 (RFC 2104), constant-time compare | `crypto_core/integrity.py` |
| HKDF (RFC 5869), session-key derivation | `crypto_core/key_derivation.py` |
| Encrypt-then-MAC | `crypto_core/authenticated_encryption.py` |

**Supporting tools, stated honestly:** Python's `int` for big numbers, the `secrets` module
(OS random source) for randomness, and `asn1crypto` for encoding certificates. Nothing performs
a cryptographic operation on our behalf. `tests/test_from_scratch.py` enforces this: it fails if
any module imports `hashlib`, `hmac`, `cryptography`, `ssl` or similar, or uses built-in
three-argument `pow()`.

Correctness is checked against FIPS 197, NIST SP 800-38A, FIPS 180-4, RFC 4231 and RFC 5869
vectors, and against the `cryptography` library: our signatures match byte for byte, and
certificates we sign are accepted by it. Details: [docs/cryptography.md](docs/cryptography.md).

## 6. PKI in this project

The full description is in [docs/pki.md](docs/pki.md). In short:

- **CA responsibilities:** generate its key pair and self-signed root, authorize and validate
  requests, sign certificates, renew them, and serve them by identity.
- **Trust anchor.** `cipherlink setup` copies the root certificate into each instance's folder
  once. Instances **never** download or accept a CA key from the network.
- **CSR workflow.** The instance generates its own key pair, builds a PKCS#10 CSR (identity +
  public key) signed with its private key, and sends it with an enrollment proof. The private key
  never leaves the instance.
- **Authorization.** Each identity has a one-time enrollment token. The instance sends
  `HMAC(token, CSR)`, not the token, so the token is not exposed on plain HTTP and the proof only
  works for that exact CSR.
- **Issuance.** The CA issues an X.509 v3 certificate: identity, key, issuer, random serial,
  validity, `digitalSignature + keyEncipherment`, `CA:false`.
- **Renewal.** A request signed with the private key of the identity's current certificate (even
  if expired). Done automatically at startup and before sending, or on demand from the GUI.
- **Retrieval and verification.** A peer's certificate is fetched from the CA by name, then
  checked: CA signature, issuer, key usage, identity, validity period, key parameters. Any failure
  aborts and nothing is sent.
- **CA unavailable.** No new session can be started in either direction. A session that is
  already established keeps working until it expires. No certificate cache bypasses the checks.

## 7. How a message travels

1. **Initialization** (per instance): load or generate key pair, check the stored certificate,
   enroll or renew if needed.
2. **First message to a peer:** fetch + verify the peer's certificate, pick a random 32-byte
   master secret, encrypt it to the peer's certified key (RSA-OAEP), sign the handshake and POST
   it. The peer fetches + verifies *our* certificate, checks the signature, decrypts the secret,
   and replies with a signature and a key-confirmation MAC.
3. **Both sides** derive the same keys with HKDF.
4. **Every message:** AES-128-CBC with a fresh IV, then HMAC-SHA-256 over header, IV and
   ciphertext, POSTed to the peer. The peer checks the MAC **before** decrypting, then checks the
   sequence number against replay.
5. **Replies** use a separate session in the opposite direction, with its own certificate checks.

Sequence diagrams: [docs/architecture.md](docs/architecture.md).

## 8. HTTP communication

All traffic is HTTP, as the project document requires.

| Service | Routes |
|---|---|
| CA | `GET /health`, `POST /enroll`, `POST /renew`, `GET /certificates/{identity}`, `GET /status`, `POST/DELETE /admin/identities` (local GUI), `GET /` (status page) |
| Instance (peers) | `GET /health`, `GET /identity`, `GET /certificate/status`, `POST /handshake`, `POST /messages` |
| Instance (own GUI, loopback only) | `GET /`, `/ui/api/*` |

Errors are JSON `{"error": {"code": ..., "message": ...}}` with meaningful status codes.
Full reference with examples: [docs/api.md](docs/api.md).

## 9. Security considerations

- Endpoint private keys are generated by the endpoint and never sent anywhere.
- A peer's key is trusted only after its certificate verifies; failure aborts the exchange.
- The handshake is signed, so nobody can substitute the session key.
- The MAC is verified before decryption; replayed messages and handshakes are rejected.
- Secrets are excluded from logs, the GUI and API errors; `data/` is git-ignored.
- **Application-level encryption is not transport security.** With plain HTTP, an observer still
  sees who talks to whom, when, message sizes, and the (public) certificates. The content and the
  session key are protected; metadata is not. The CA's responses are not secret and need not be:
  certificates are public and verified by signature.

## Known limitations

- **No forward secrecy.** Session keys are transported with RSA. Someone who records traffic and
  later steals an instance's private key can decrypt past sessions.
- **No certificate revocation.** A compromised key stays trusted until its certificate expires.
  Short validity is the only mitigation.
- **Not hardened.** Pure-Python arithmetic is not constant time; blinding and constant-time MAC
  comparison reduce, but do not remove, timing risks.
- **Private keys are protected by file permissions only**, not encrypted at rest.
- **Sessions and message history live in memory** and are lost on restart (a new handshake happens
  automatically; the history is gone).
- Identities are administered locally with `setup` or `cipherlink identity add/remove`; there is
  no open online registration.
- Clocks must agree to within about a minute (handshake and renewal timestamps).
- A captured handshake replayed within 60 s of the *receiver's restart* would be accepted, but it
  yields a session nobody can use, since only the two honest parties know the key.
- No rate limiting; anyone who can reach an instance can make it query the CA.
- One CA, no intermediates, RSA only.

## Installation

Requires [uv](https://docs.astral.sh/uv/) (it provides the right Python automatically).

```powershell
uv sync
```

This creates `.venv` with locked dependency versions (`uv.lock`).

## Configuration

`uv run cipherlink setup` writes everything under `data/`:

| Path | Contents |
|---|---|
| `data/ca/` | CA private key `ca.key`, root certificate `ca.crt`, `registry.json` (identities, tokens, issued certificates), `config.json` (host, port) |
| `data/<name>/config.json` | identity, listening address, CA URL, peers' URLs, enrollment token |
| `data/<name>/trusted_ca.crt` | the provisioned trust anchor |
| `data/<name>/private.key`, `certificate.crt` | created by the instance on first start |

Options: `setup --identities ann ben cy` (any number of instances), `--ca-port`, `--first-port`,
`--force` (deletes the data folder, but only if this tool created it). CA certificate lifetime:
`cipherlink ca --validity SECONDS` (default 86400). Session lifetime: `session_lifetime` in an
instance's `config.json` (default 600 s).

Add an identity without resetting the CA or existing keys:

```powershell
uv run cipherlink identity add sara
```

You can also manage identities in the CA page at `http://127.0.0.1:8000`: use **Add an identity**
to create and start a new instance, or use **Remove** in that identity's row. The messaging pages
refresh their recipient dropdowns automatically; choose the person under **Talking with** before
you send a message. The CA page returns a link to the new instance.

From the CLI, remove an identity and delete its local key, certificate, and configuration:

```powershell
uv run cipherlink identity remove martin
```

Removal permanently deletes that identity's local private key, certificate, and configuration and
makes its certificate unavailable from the CA. The CA page performs the change live; CLI-only
addition requires starting the new instance with `uv run cipherlink instance NAME`.

## Running the system

Create the CA, two identities, and provision trust (once):

```powershell
uv run cipherlink setup
```

Then start each service in **its own terminal**. For a demo, use short-lived certificates:

```powershell
uv run cipherlink ca --validity 120
```

```powershell
uv run cipherlink instance ahmad
```

```powershell
uv run cipherlink instance martin
```

| | URL |
|---|---|
| CA status page | http://127.0.0.1:8000 |
| Ahmad's GUI | http://127.0.0.1:8001 |
| Martin's GUI | http://127.0.0.1:8002 |

On first start each instance generates a key pair (about a second) and enrolls automatically.

For one-command launch and cleanup, use `run_examiner_demo.ps1` from the project folder:

```powershell
.\run_examiner_demo.ps1
```

Add or remove identities as part of the launch, for example:

```powershell
.\run_examiner_demo.ps1 -AddIdentities @('sara', 'layla')
.\run_examiner_demo.ps1 -RemoveIdentities @('martin')
```

The launcher starts the CA and each configured instance, opens their pages, then stops its services
when you press Enter in the launcher window. Once it is running, you can add or remove identities
from the CA page without restarting the demo.

## Using the graphical interface

Open both instance pages side by side.

- **Header:** identity, address, and two status chips for the Certificate Authority and your own
  certificate (with the time left).
- **Conversation:** choose the person under **Talking with**, type, and press Enter or **Send**
  (Shift+Enter adds a line). Sent and received messages are visually distinct; **What travelled over
  HTTP** shows the exact encrypted payload. **Check certificate** runs the full check on demand;
  **End session** forces the next message to re-verify and re-key.
- **Your certificate:** state and expiry, **Certificate details**, and **Renew certificate**.
- **What's happening:** every step as it happens (enrollment, certificate checks, handshake,
  encryption, delivery, rejections). It contains no keys.
- Errors appear in red with a code, e.g. `certificate_expired`.

## Running the tests

```powershell
uv run pytest
```

334 tests at the last full run, roughly two minutes (the integration tests start real processes and wait for
real certificates to expire). Parts: `tests/test_public_key.py`, `test_symmetric_encryption.py`,
`test_integrity.py`, `test_certificates.py`, `test_pki.py`, `test_messaging.py`,
`test_cli.py`, `test_from_scratch.py`, `test_integration.py`.

```powershell
uv run ruff check .
```

```powershell
uv run python scripts/benchmark.py
```

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `No CA found. Run cipherlink setup first.` | run `uv run cipherlink setup` |
| `'data' already exists` | use `setup --force` to start over |
| Port already in use | stop the other process, or run `setup` with different `--ca-port` / `--first-port` |
| Red chip "Certificate Authority unreachable" | start the CA; new sessions cannot be created until it is up (by design) |
| `certificate_expired` on the sender | the **recipient's** certificate expired; have the recipient click **Renew certificate** |
| `enrollment_rejected` | the token in `data/<name>/config.json` does not match the CA; re-run `setup --force` |
| `local_certificate_invalid` | the stored certificate or key is corrupted or mismatched; delete `data/<name>/certificate.crt` (and `private.key` only if you accept a new identity key) and restart |
| `unknown_session` / new handshake after a restart | expected; sessions are in memory, the sender re-keys automatically |
| Clock errors (`stale_handshake`) | system clocks differ by more than about a minute |
