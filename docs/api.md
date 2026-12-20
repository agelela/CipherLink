# HTTP API reference

All services speak JSON over HTTP. Binary values (signatures, ciphertext, IVs, tags, wrapped keys)
are Base64. Values below are shortened with `…`. Every failure has the same shape:

```json
{ "error": { "code": "certificate_expired", "message": "certificate of 'martin' rejected: ..." } }
```

Messages name the problem and never include keys, tokens or submitted values. A request body that
is not valid JSON, has a missing or extra field, or a wrongly typed or shaped value gets
`400 malformed_request`, listing the offending field names only. An unexpected internal failure
gives `500 internal_error` with no detail (the cause goes to the server log).

## Certificate Authority (default `http://127.0.0.1:8000`)

| Method and path | Purpose | Success |
|---|---|---|
| `GET /health` | liveness | `200 {"status":"ok","service":"ca"}` |
| `POST /enroll` | CSR + proof → certificate | `201` new, `200` repeat of the same request |
| `POST /renew` | CSR + signed request → new certificate | `201` |
| `GET /certificates/{identity}` | current certificate of an identity | `200` |
| `GET /status` | public summary (no tokens/keys) | `200` |
| `GET /` | HTML status page | `200` |
| `POST /admin/identities` | add and start a local identity (loopback GUI only) | `201` |
| `DELETE /admin/identities/{identity}` | remove local identity data (loopback GUI only) | `200` |

The identity-management routes require the `x-cipherlink-ui: 1` header and a loopback client and
Host. The CA page uses these routes to provision identities and update each instance's peer list.
The recipient dropdown in an instance refreshes from that configuration automatically.

`POST /admin/identities` accepts `{ "identity": "sara" }`. It provisions the trust anchor and
enrollment token, assigns an available local port, starts the instance, and returns its URL.
Removing an identity deletes its local private key, certificate, configuration, and CA registry
record.

### `POST /enroll`

```json
{ "csr": "-----BEGIN CERTIFICATE REQUEST-----\n…", "proof": "9f2c…(64 hex chars)" }
```

`proof = HMAC-SHA256(token, "cipherlink-enroll-v1\n" + csr)`, hex. Response:
`{ "certificate": "-----BEGIN CERTIFICATE-----\n…" }`.

| Status | `code` | Meaning |
|---|---|---|
| 400 | `invalid_csr` | unparsable CSR, bad signature (no proof of possession), invalid identity, unacceptable key |
| 400 | `malformed_request` | missing/extra/mistyped field (e.g. an attempt to include `private_key`) |
| 403 | `enrollment_rejected` | unknown identity **or** wrong proof (deliberately indistinguishable) |
| 409 | `already_enrolled` | identity already has a certificate for a different key |
| 500 | `ca_storage_error` | the CA's records are unreadable |

### `POST /renew`

```json
{ "csr": "…", "certificate": "…(current certificate)", "timestamp": 1797500000,
  "signature": "…(base64)" }
```

`signature` = RSA signature, by the private key of `certificate`, over
`"cipherlink-renew-v1\n" + timestamp + "\n" + SHA256(certificate) + "\n" + csr`.

| Status | `code` | Meaning |
|---|---|---|
| 400 | `invalid_csr`, `malformed_request` | as above (also a signature that is not Base64) |
| 403 | `renewal_rejected` | timestamp off by more than 120 s; certificate not genuine; not signed by its key; identity has no certificate |
| 409 | `renewal_rejected` | presented certificate is not the most recent one for the identity |

### `GET /certificates/{identity}`

`200 {"identity":"martin","certificate":"-----BEGIN CERTIFICATE-----\n…"}`. `400 invalid_identity`
for a malformed name; `404 certificate_not_found` if unknown or not yet enrolled.

## Messaging instance (default `http://127.0.0.1:8001`, `8002`)

### Routes used by peers

| Method and path | Purpose |
|---|---|
| `GET /health` | `200 {"status":"ok","service":"instance","identity":"ahmad"}` |
| `GET /identity` | `200 {"identity":"ahmad"}` |
| `GET /certificate/status` | state of this instance's certificate |
| `POST /handshake` | key establishment (below) |
| `POST /messages` | deliver an encrypted message (below) |

`GET /certificate/status` → `{"state":"valid|expired|missing|invalid","detail":"…","certificate":{identity, issuer, serial, not_before, not_after, fingerprint, key_bits}|null}`.

### `POST /handshake`

```json
{
  "version": 1,
  "session_id": "de3dc63b723c10b95d1d1d1be5a3056a",
  "sender": "ahmad", "recipient": "martin",
  "timestamp": 1797500000,
  "sender_fingerprint":    "a6c4786f…(64 hex)",
  "recipient_fingerprint": "b143cd86…(64 hex)",
  "encrypted_key": "…(RSA-OAEP of the 32-byte master secret)",
  "signature": "…(RSA signature by the sender over all the other fields)"
}
```

Success `201`:
`{"session_id":"…","confirmation":"…(HMAC)","signature":"…(responder's signature)"}`.

| Status | `code` | Meaning |
|---|---|---|
| 400 | `malformed_request` | bad shape, types, lengths or Base64 |
| 400 | `wrong_recipient` | addressed to another identity |
| 400 | `key_mismatch` | wrapped key cannot be decrypted with our private key |
| 400 | `invalid_key_exchange` | decrypted key has the wrong length |
| 401 | `stale_handshake` | timestamp more than 60 s from our clock |
| 401 | `certificate_not_found` | the CA has no certificate for the claimed sender |
| 401 | `certificate_mismatch` | the sender's fingerprint is not the certificate the CA holds |
| 401 | `invalid_handshake_signature` | not signed by the sender's certified key |
| 403 | `certificate_expired`, `invalid_signature`, `untrusted_certificate`, `identity_mismatch`, `malformed_certificate`, `invalid_key_usage`, `invalid_public_key`, `certificate_not_yet_valid` | the sender's certificate failed verification |
| 409 | `key_mismatch` | made for a certificate of ours that is no longer current |
| 409 | `replay_detected` | session ID already processed |
| 502 | `certificate_retrieval_failed` | the CA answered but unusably |
| 503 | `ca_unavailable` | cannot reach the CA, so the sender cannot be verified |
| 503 | `local_certificate_invalid` | our own certificate is unusable |

### `POST /messages`

```json
{
  "version": 1, "session_id": "de3dc63b…", "sender": "ahmad", "recipient": "martin",
  "seq": 1,
  "iv": "…(16 bytes)", "ciphertext": "…(AES-128-CBC)", "tag": "…(HMAC-SHA-256)"
}
```

Success `201 {"status":"delivered","seq":1}`.

| Status | `code` | Meaning |
|---|---|---|
| 400 | `malformed_request` | bad shape or Base64 |
| 400 | `decryption_failed` | authenticated but not decryptable (bad padding or not UTF-8) |
| 401 | `integrity_failure` | **MAC verification failed. Nothing was decrypted.** |
| 401 | `session_mismatch` | sender/recipient does not match the session |
| 409 | `unknown_session` | no such session (e.g. receiver restarted): sender re-keys |
| 409 | `session_expired` | session lifetime or a certificate ended: sender re-keys |
| 409 | `replay_detected` | sequence number not greater than the last accepted |

## Local GUI API (loopback only)

`GET /` serves the GUI and `/ui/api/*` serves its data. These routes can read plaintext and send
as this identity, so they are refused (`403 local_only`) unless the TCP client is `127.0.0.1` /
`::1` **and** the `Host` header is `localhost` / `127.0.0.1` (blocks DNS-rebinding), and every
`POST` must carry `X-CipherLink-UI: 1` (a header a cross-site form cannot set, blocking CSRF).

| Method and path | Body | Result |
|---|---|---|
| `GET /ui/api/state` | | identity, endpoint, CA reachability, certificate, peers, message history, activity log |
| `POST /ui/api/send` | `{"recipient":"martin","text":"…"}` (1-10000 chars) | `201` the stored message entry |
| `POST /ui/api/renew` | `{}` | `200` new certificate status |
| `POST /ui/api/verify` | `{"peer":"martin"}` | `200` verified certificate details, or the error |
| `POST /ui/api/end-session` | `{"peer":"martin"}` | `200`, next send re-verifies and re-keys |

Errors from `send` (besides those above): `404 unknown_peer`, `400 message_too_long`,
`403` + a certificate code when the **recipient's** certificate fails, `404 certificate_not_found`,
`502 key_exchange_failed` (peer refused, forged answer), `502 key_mismatch` (peer derived a
different key), `502 delivery_failed`, `503 peer_unavailable`, `503 ca_unavailable`,
`503 local_certificate_invalid`.

## Example: send and receive from the command line

With the CA and both instances running (see the README), from PowerShell:

```powershell
$h = @{ "X-CipherLink-UI" = "1" }
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8001/ui/api/send -Headers $h `
  -ContentType "application/json" -Body '{"recipient":"martin","text":"hello from the shell"}'
(Invoke-RestMethod http://127.0.0.1:8002/ui/api/state).messages | Where-Object direction -eq received
```

The first call returns the sent entry including `wire`, exactly what crossed the network: an
`iv`, `ciphertext` and `tag`, but not the text. The second shows Martin's decrypted copy.
