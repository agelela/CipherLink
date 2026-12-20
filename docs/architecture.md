# Architecture

Diagrams are [Mermaid](https://mermaid.js.org/); GitHub, VS Code and most Markdown viewers render
them. Each one describes what the code does, and names the function responsible.

## Components

```mermaid
flowchart LR
  subgraph CA["Certificate Authority process (cipherlink.ca)"]
    CAapp["app.py<br/>HTTP API + status page"] --> Auth["authority.py<br/>registry, enroll, renew, retrieve"]
    Auth --> PKI1["pki.certificates<br/>issue / verify X.509 + CSR"]
    Auth --> Core1["crypto_core<br/>RSA, SHA-256, HMAC"]
  end
  subgraph INST["Instance process (cipherlink.instance), one per identity"]
    IApp["app.py<br/>peer routes + GUI API"] --> Msg["messaging.py<br/>handshake, sessions,<br/>encrypt / decrypt"]
    IApp --> Ident["identity.py<br/>key, certificate lifecycle,<br/>peer certificate checks"]
    Msg --> Ident
    Msg --> Core2["crypto_core<br/>RSA-OAEP, AES-CBC, HMAC, HKDF"]
    Ident --> PKI2["pki.certificates"]
    GUI["static/ GUI<br/>(browser)"] -->|"/ui/api (loopback only)"| IApp
  end
  Ident -- "POST /enroll, /renew<br/>GET /certificates/{id}" --> CAapp
  Msg -- "POST /handshake, /messages" --> IApp2["peer instance"]
  Store1[("data/ca<br/>ca.key, ca.crt, registry.json")] --- Auth
  Store2[("data/NAME<br/>private.key, certificate.crt,<br/>trusted_ca.crt, config.json")] --- Ident
```

`crypto_core` has no dependency on any other part of the project and imports nothing outside the
standard library. `pki` is the only module that uses asn1crypto.

## Deployment

Three independent OS processes on one machine (they could equally run on three machines; only
the URLs in `config.json` would change).

```mermaid
flowchart TB
  subgraph PC["One computer (demo)"]
    P1["uv run cipherlink ca<br/>127.0.0.1:8000"]
    P2["uv run cipherlink instance ahmad<br/>127.0.0.1:8001"]
    P3["uv run cipherlink instance martin<br/>127.0.0.1:8002"]
    B1["browser tab<br/>localhost:8001"] --> P2
    B2["browser tab<br/>localhost:8002"] --> P3
    B3["browser tab<br/>localhost:8000 (CA status)"] --> P1
  end
  P2 <-- "HTTP" --> P1
  P3 <-- "HTTP" --> P1
  P2 <-- "HTTP" --> P3
```

Each service listens on `127.0.0.1` only by default. The trust anchor is the single thing that is
**not** exchanged over the network: `setup` copies `ca.crt` into `data/<name>/trusted_ca.crt`.

## Sequence: certificate enrollment

Function names in brackets. This runs at instance start when no certificate exists
(`Identity.ensure_certificate`).

```mermaid
sequenceDiagram
  participant I as Instance (ahmad)
  participant C as CA
  Note over I,C: Before this: setup copied the CA root certificate to ahmad (out of band)<br/>and registered "ahmad" with a one-time token known to both
  I->>I: generate RSA-2048 key pair [Identity.key]; private key stays on disk locally
  I->>I: build CSR(identity, public key), signed with private key [create_csr]
  I->>I: proof = HMAC-SHA256(token, "cipherlink-enroll-v1" + CSR) [enrollment_proof]
  I->>C: POST /enroll {csr, proof}   (no private key, no token)
  C->>C: verify CSR signature = proof of possession [verify_csr]
  C->>C: identity registered? proof matches token? (same 403 for both failures)
  C->>C: issue X.509 certificate, sign with CA key [issue_certificate]
  C-->>I: 201 {certificate}
  I->>I: verify certificate against trusted root, identity, and own public key [_accept_issued]
  I->>I: store certificate.crt
```

Renewal (`Identity._renew`, `CertificateAuthority.renew`) replaces the proof with a signature:
`POST /renew {csr, certificate, timestamp, signature}`, where the signature is made with the
private key of the certificate being replaced. The CA checks that the certificate is genuine (an
expired one is acceptable here), is the **latest** one issued to that identity, that the
signature verifies, and that the timestamp is within 120 s. It then issues a new certificate.

## Sequence: certificate retrieval and verification

`Identity.fetch_peer_certificate`; used by the initiator **and** by the receiver of a handshake.

```mermaid
sequenceDiagram
  participant A as Instance A
  participant C as CA
  A->>C: GET /certificates/martin
  alt CA unreachable
    C--xA: (no answer)
    A->>A: abort: 503 ca_unavailable (nothing trusted, nothing sent)
  else no certificate on file
    C-->>A: 404 certificate_not_found
    A->>A: abort
  else certificate returned
    C-->>A: 200 {certificate}
    A->>A: 1 parse DER strictly [malformed_certificate]
    A->>A: 2 issuer == trusted root subject [untrusted_certificate]
    A->>A: 3 verify CA signature with the root public key [invalid_signature]
    A->>A: 4 end-entity, digitalSignature + keyEncipherment, no unknown critical extension [invalid_key_usage]
    A->>A: 5 RSA key is 2048-4096 bits, e = 65537 [invalid_public_key]
    A->>A: 6 subject == "martin" [identity_mismatch]
    A->>A: 7 validity period contains now [certificate_expired / not_yet_valid]
    A->>A: extract martin's public key; only now may it be used
  end
```

A failure at any step raises a specific error, the activity log records `REJECTED ...`, and the
exchange is aborted before any key material is generated.

## Sequence: key establishment

`Messenger._handshake` (initiator) and `Messenger.accept_handshake` (responder).

```mermaid
sequenceDiagram
  participant A as Instance A (initiator)
  participant C as CA
  participant B as Instance B (responder)
  A->>C: fetch + verify B's certificate (see above)
  A->>A: master = 32 random bytes; session_id = 16 random bytes
  A->>A: wrapped = RSA-OAEP(B.public_key, master, label = session_id)
  A->>A: sig = RSA-sign(A.private_key, canonical(handshake fields))
  A->>B: POST /handshake {session_id, sender, recipient, timestamp,<br/>sender_fingerprint, recipient_fingerprint, encrypted_key, signature}
  B->>B: recipient is me? timestamp within 60 s?
  B->>C: fetch + verify A's certificate (same checks, expected identity = sender)
  B->>B: fingerprint in message == certificate from CA? signature valid for A's certified key?
  B->>B: recipient_fingerprint == my current certificate?
  B->>B: session_id not seen before? (replay)
  B->>B: master = RSA-OAEP-decrypt(B.private_key, wrapped, label)
  B->>B: enc_key, mac_key, confirm_key = HKDF(master, salt = session_id)
  B-->>A: 201 {confirmation = HMAC(confirm_key, transcript), signature = B-sign(transcript)}
  A->>A: B's signature valid for B's certified key? confirmation matches my derived confirm_key?
  A->>A: same keys derived; session stored until min(lifetime, A cert expiry, B cert expiry)
```

The signature binds `sender`, `recipient`, both certificate fingerprints, the timestamp and the
wrapped key together, so an attacker cannot swap the wrapped key, redirect the handshake, or
replay it. The confirmation proves B really recovered the same master secret ("key mismatch" is
detected here, not at the first failed message).

## Sequence: sending an encrypted message

`Messenger.send` / `_transmit` and `Messenger.accept_message`.

```mermaid
sequenceDiagram
  participant G as GUI (browser)
  participant A as Instance A
  participant B as Instance B
  participant H as B's GUI
  G->>A: POST /ui/api/send {recipient, text}   (loopback only)
  A->>A: own certificate valid? if expired: renew first [ensure_certificate]
  A->>A: open session with B? if not: key establishment (above)
  A->>A: seq = last + 1; header = canonical(version, session_id, sender, recipient, seq)
  A->>A: iv = random 16 bytes; ct = AES-128-CBC(enc_key, iv, PKCS7(text))
  A->>A: tag = HMAC-SHA256(mac_key, len(header) + header + iv + ct)
  A->>B: POST /messages {header fields, iv, ciphertext, tag}
  B->>B: known, unexpired session? sender and recipient match it?
  B->>B: verify tag (constant time) BEFORE any decryption  [401 integrity_failure]
  B->>B: seq > last accepted seq?                           [409 replay_detected]
  B->>B: AES-CBC decrypt, remove padding, decode UTF-8
  B-->>A: 201 {status: delivered}
  H->>B: GET /ui/api/state (polling)  → plaintext shown to the user
```

If B restarted or the session expired, B answers `409 unknown_session` / `session_expired`; A
then performs a new handshake once and resends. Plaintext exists only inside A's and B's
processes and GUIs; it is never sent to the CA.

## Directions and keys

There is one session **per direction**. A→B uses keys derived from a master secret A chose;
B→A is a separate handshake, with its own certificate fetch and verification by both sides, and
independent keys. So "the same authentication checks in the opposite direction" happens
literally, and a compromise of one direction's keys does not expose the other.
