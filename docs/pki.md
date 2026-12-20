# Public Key Infrastructure

## What PKI is, and the problem it solves

Public-key cryptography lets Ahmad encrypt to Martin using Martin's *public* key. That only helps if
Ahmad knows the key really belongs to Martin. If an attacker can hand Ahmad their own key and say
"this is Martin's", Ahmad encrypts to the attacker. A PKI solves this with a **trusted third party**,
the Certificate Authority, that signs a statement binding an identity to a public key: a
**certificate**. Anyone who already knows the CA's public key can check that signature.

In this project:

- the CA is a separate process (`cipherlink ca`) with its own key pair;
- certificates are **X.509 v3** (the format used on the web), encoded in DER/PEM;
- requests for certificates are **PKCS#10 CSRs**;
- instances trust exactly one thing in advance: the CA's root certificate.

## How an endpoint knows which CA to trust

`cipherlink setup` creates the CA and then **copies the root certificate into each instance's
folder** (`data/<name>/trusted_ca.crt`). That copy is the trust anchor, the "trusted initial
configuration" the project document requires. Instances never fetch it from the network, and
there is no API to do so. The CA's status page shows the root's SHA-256 fingerprint, which
`setup` also prints, so a human can compare them.

If an attacker could modify that file, they could make an instance trust their own CA; protecting
the provisioning step is outside the software's reach, as in any PKI.

## The CA

Code: `cipherlink/ca/authority.py` (logic) and `app.py` (HTTP). State in `data/ca/`:

| File | Contents |
|---|---|
| `ca.key` | CA private key (RSA-2048), owner-only permissions, never transmitted |
| `ca.crt` | self-signed root certificate (CA:true, keyCertSign, 10 years) |
| `registry.json` | authorized identities, their enrollment tokens, issued certificates and history |
| `config.json` | listening address |

Responsibilities, with the function that does each:

| Responsibility | Function |
|---|---|
| Key generation, root certificate | `CertificateAuthority.initialize` |
| Authorize identities | `register_identity` (setup or local CA GUI) |
| Remove identities | `unregister_identity` (local CA GUI or CLI) |
| CSR reception and validation | `enroll` → `pki.verify_csr` |
| Signing and issuance | `_issue` → `pki.issue_certificate` |
| Renewal | `renew` |
| Retrieval | `get_certificate` |
| Status for the web page | `status` (no tokens or keys) |

### Authorization model

The project document says the CA must validate that an endpoint may request a certificate for the
identity it claims. The mechanism is a **per-identity one-time enrollment token**:

1. An administrator registers the identity: `register_identity("ahmad")` creates a random token,
   stored by the CA and written to `data/ahmad/config.json` by `setup`.
2. To enroll, ahmad sends `proof = HMAC-SHA256(token, "cipherlink-enroll-v1" ‖ CSR)`. **The token
   itself is never sent**, so it cannot be captured from plain HTTP, and the proof is valid only
   for that exact CSR (an eavesdropper cannot reuse it to enroll their own key).
3. The CA recomputes the proof. An unregistered identity and a wrong token produce the **same**
   `403 enrollment_rejected`, so identities cannot be discovered by probing.
4. After issuance the token cannot enroll a different key (`409 already_enrolled`). Repeating the
   *same* request returns the same certificate (so a lost response is harmless).

Because there is no open online registration, a stranger cannot obtain a certificate for `ahmad`,
or for any name, without that name's token. The local administrator can add or remove identities
from the loopback-only CA page, or use `cipherlink identity add/remove` locally.

## Certificate lifecycle

```mermaid
stateDiagram-v2
  [*] --> Missing
  Missing --> Valid: enroll (CSR + proof)
  Valid --> Expired: validity period ends
  Expired --> Valid: renew (signed by old key)
  Valid --> Valid: renew on demand (GUI)
  Expired --> Rejected: peer refuses to use it
  Valid --> Invalid: stored file corrupted / key mismatch
  Invalid --> [*]: operator must intervene
```

### Enrollment

Instance side: `Identity._enroll`; CA side: `CertificateAuthority.enroll`.

1. The instance generates its RSA-2048 key pair locally and stores `private.key`.
2. It builds a CSR containing its **identity (common name)** and **public key**, signed with the
   private key. This signature is the **proof of possession**: the CA knows the requester holds
   the matching private key. The CSR contains no private value (a test searches the encoded bytes
   for the private numbers).
3. It sends `POST /enroll {csr, proof}`.
4. The CA checks that the CSR is well formed (one valid common name, RSA key of acceptable size
   and exponent, supported signature algorithm), that its signature verifies, and the token proof.
5. The CA issues a certificate: random 120-bit serial; issuer = CA; subject = identity; validity
   from 30 s in the past (to tolerate small clock differences) until now + lifetime, never beyond
   the CA's own expiry; extensions: `basicConstraints CA:false` (critical), `keyUsage
   digitalSignature + keyEncipherment` (critical), subject/authority key identifiers, subject
   alternative name; signed `sha256WithRSAEncryption` using the project's RSA.
6. The instance **verifies the returned certificate itself** (trust anchor, identity, and that it
   contains *its own* public key) before storing `certificate.crt`.

### Renewal

Instance side: `Identity._renew`; CA side: `CertificateAuthority.renew`. Triggered
automatically at startup when the certificate has expired, again before a message is sent, and on
demand with the GUI button.

1. The instance builds a fresh CSR and **signs** `"cipherlink-renew-v1" ‖ timestamp ‖
   SHA-256(current certificate) ‖ CSR` with the private key of its current certificate.
2. It sends `POST /renew {csr, certificate, timestamp, signature}`.
3. The CA verifies: CSR valid; timestamp within 120 s (against replay); the presented
   certificate is genuine (CA signature, issuer, identity; **expiry is allowed here**, because
   expired certificates are exactly what is renewed); the signature verifies under that
   certificate's key; and it is the **most recent** certificate issued to the identity
   (`409 renewal_rejected` otherwise, so an old certificate cannot be used again).
4. It issues a new certificate with a new serial. The instance verifies and stores it.

Renewal reuses the same key pair. A new key would also work; the CSR would carry it.

### Retrieval

`GET /certificates/{identity}` returns the certificate currently on file, or `404
certificate_not_found`. It needs no authentication, since certificates are public and nothing the
CA returns is trusted until the receiver verifies it.

### Verification

`pki.certificates.verify_certificate`, called by `Identity.fetch_peer_certificate` for every peer
certificate, and by instances for their own certificate. In order:

| # | Check | Failure code |
|---|---|---|
| 1 | The trust anchor itself is well formed, self-signed and unexpired | (local configuration error) |
| 2 | Certificate parses strictly as DER | `malformed_certificate` |
| 3 | Issuer equals the trust anchor's subject | `untrusted_certificate` |
| 4 | **CA signature verifies** with the trust anchor's public key | `invalid_signature` |
| 5 | End-entity (not a CA), `digitalSignature` and `keyEncipherment` present, no unknown critical extension | `invalid_key_usage` |
| 6 | Public key is RSA, 2048-4096 bits, odd modulus, e = 65537 | `invalid_public_key` |
| 7 | **Subject equals the identity we meant to reach** | `identity_mismatch` |
| 8 | **Validity period contains the current time** | `certificate_expired`, `certificate_not_yet_valid` |

Only after all pass does the code return the public key. There is no function that returns a key
from an unverified certificate except `read_unverified`, which is used only for display and
bookkeeping and is named accordingly.

## Why private keys stay local

A private key is the identity. If the CA (or any server) held it, the CA could impersonate every
user and a CA compromise would expose every user's past and future messages. So:

- keys are generated **by the endpoint**, in its own process;
- the CSR carries only the public key, and proves possession by signing;
- the CA API has no field that could carry a private key (`extra="forbid"` rejects unknown fields);
- tests assert that no PEM private key, and no private number in decimal, hex or base64 form,
  appears in any request sent to the CA or to a peer, and that the CA's folder contains exactly one private key, its own.

## Handling failures

| Situation | Behavior |
|---|---|
| CA unreachable when needed | `503 ca_unavailable`. No new session in either direction; nothing is trusted unverified. |
| CA unreachable, session already open | The session continues until it expires (it was authenticated while the CA was up). |
| Peer certificate missing | `404 certificate_not_found`; abort. |
| Peer certificate expired, forged, wrong identity, untrusted CA, malformed | specific `4xx` code (see above); abort before any key is generated or sent. |
| Enrollment refused | `403 enrollment_rejected`, shown in the GUI and activity log. |
| Renewal refused | `403`/`409 renewal_rejected`. |
| CA returns an unacceptable certificate | refused by the instance (`502 invalid_ca_response`), not stored. |
| Local certificate or key corrupted | status `invalid`; sending is blocked (`local_certificate_invalid`); files are **not** overwritten. |

There is deliberately **no certificate cache** used to skip a CA lookup when starting a new
session. The trade-off is that a CA outage blocks new conversations; the benefit is that the
policy is easy to state and to verify.

## Limitations

- No revocation (CRL/OCSP). A stolen key stays valid until its certificate expires, so short
  lifetimes matter.
- One root CA, no intermediates; RSA only.
- The enrollment token is stored in plain text at the CA (the CA needs it to check the HMAC) and in
  the instance's `config.json`.
- Identity administration is local; there is no open online registration endpoint.
