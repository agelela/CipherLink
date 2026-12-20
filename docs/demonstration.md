# Demonstration script

About 12 minutes. Everything here runs on one computer. Use **short-lived certificates** (120 s) so
expiry and renewal can be shown live; the cost is that you have to keep moving.

Layout that works well: three browser windows side by side (CA status, Ahmad, Martin) and the three
terminals visible or one click away.

## 0. Preparation (before the examiner arrives)

```powershell
uv sync
```

```powershell
uv run cipherlink setup --force
```

Note the root certificate fingerprint it prints. Do **not** start the services yet.

## 1. The CA starts

```powershell
uv run cipherlink ca --validity 120
```

Open <http://127.0.0.1:8000>.

**Observe:** the **Trust anchor** card; its SHA-256 fingerprint equals the one `setup` printed.
Both identities are listed as *Not enrolled yet*. *Say:* "This is the trust anchor. Each instance
already has a copy of this root certificate, put there by `setup`. They will never download it."

## 2. Instance A starts, enrolls and gets its certificate

```powershell
uv run cipherlink instance ahmad
```

Open <http://127.0.0.1:8001>.

**Observe in Ahmad's *What's happening* log:** *No local certificate found: enrolling with the CA*,
*Generating RSA-2048 key pair*, *Created CSR for 'ahmad'*, *Certificate … verified and stored*.
The header chip turns green: "Certificate valid · 2 min left". *Say:* "Ahmad generated her own key
pair. Only the public key went to the CA, inside the CSR, signed to prove she holds the private
key. The CA authorized the request by checking an HMAC of the CSR keyed by her enrollment token."

## 3. Instance B starts

```powershell
uv run cipherlink instance martin
```

Open <http://127.0.0.1:8002>. Same sequence. Refresh the CA page: both identities now show
**valid** with their serial numbers, expiry times and history `enrollment`.

You can also show the files: `data\ahmad\private.key` exists **only** under `ahmad`; `data\ca`
holds just the CA's own key. (Do not display the key contents.)

## 4. Certificate retrieval and verification

In Ahmad's page choose Martin under **Talking with** and click **Check certificate**.

**Observe:** a "Checked at …" line saying who signed the certificate and when it expires, and activity lines *Requesting the
certificate of 'martin' from the CA* and *Certificate of 'martin' verified: CA signature, validity
period, identity, key usage*. *Say:* "Ahmad obtained Martin's certificate from the CA and checked it
against the root she already trusted: signature, that it names Martin, that it is within its dates,
and that it may be used for these purposes. Only then does she use Martin's public key."

## 5. Key establishment, encryption, HTTP transmission, decryption

Type `Hello Martin, this travelled encrypted over HTTP.` in Ahmad's page and press Enter.

**Observe on Ahmad:** the activity log shows the certificate check, *Generated a session key,
encrypted it to 'martin' with RSA-OAEP, signed the handshake*, *Secure session … established*,
*Encrypted message #1 with AES-128-CBC and added HMAC-SHA-256*, *Message delivered to 'martin' over
HTTP POST*. Expand **What travelled over HTTP** under the message: it shows `iv`, `ciphertext` and
`tag`, and **not** the text.

**Observe on Martin:** the message appears on the left, marked "Integrity checked, then decrypted";
his log shows *Incoming handshake*, certificate verification of **Ahmad**, *Handshake signature
verified*, *Decrypted the session key*, and *Message #1 from 'ahmad': MAC verified, decrypted*.

*Say:* "The session key was chosen by Ahmad, encrypted so only Martin's private key can open it, and
signed by Ahmad so nobody could substitute a different one. Both sides then derived the same
AES and HMAC keys. The CA saw none of this."

## 6. Reverse communication

In Martin's page reply `Got it Ahmad.` and press Enter.

**Observe:** Martin's log fetches and verifies **Ahmad's** certificate and runs its own handshake;
the reply shows on Ahmad's page. *Say:* "The opposite direction is a separate session with its own
certificate check and its own keys."

## 7. Message integrity (optional, from a terminal)

This script replays and forges messages straight at Martin's HTTP port, using only what a network
attacker could see (it holds no keys):

```powershell
uv run python scripts/attack_demo.py 8002
```

**Observe:** three lines: the replay gets `409 replay_detected`; the forged tag/sequence number and
the single flipped ciphertext bit each get `401 integrity_failure`. Martin's activity log shows *FAILED its integrity check.
Not decrypted.* *Say:* "The MAC is checked before anything is decrypted."

## 8. Certificate expiry and renewal

Certificates last 120 s (plus a 30 s clock allowance). Wait until the header chips on both pages
turn amber: **Certificate expired**. The CA page shows state **expired**.

In Ahmad's page, type `Are you still there?` and send.

**Observe:** a red error `certificate of 'martin' rejected: ... expired ... [certificate_expired]`.
Ahmad's log shows: *Local certificate of 'ahmad' expired ...: requesting renewal*, *Signed a
renewal request with our private key*, *Certificate … verified and stored* (she renewed herself
automatically), then *REJECTED certificate of 'martin': ... expired. Aborting.* Nothing was sent.
The CA page shows ahmad's history: `enrollment`, `renewal`.

*Say:* "Ahmad renewed her own certificate because she noticed it had expired. But she refuses to
talk to Martin until Martin's certificate is valid too. An expired certificate is not trusted."

Now in **Martin's** page click **Renew certificate**. His chip turns green and the CA page shows
`renewal` for him. Click **Send** again on Ahmad's page (the text is still there). It is
delivered. (Be quick: the new certificates also last about two minutes.)

## 9. Invalid certificate rejection

Run these while both certificates are valid; if not, click **Renew certificate** on both pages first.
They corrupt the signature on Martin's certificate **as stored at the CA**, as a forging attacker or a
faulty CA would.

```powershell
uv run cipherlink demo tamper martin
```

In Ahmad's page click **End session**, then **Check certificate**.

**Observe:** a red line `certificate of 'martin' rejected: CA signature on the certificate is
invalid (forged, altered, or from another CA) [invalid_signature]`. Sending a message gives the same
error and nothing reaches Martin. *Say:* "The CA's signature did not verify against the trusted root,
so the certificate was rejected and the key exchange never started."

Repair it:

```powershell
uv run cipherlink demo restore martin
```

Click **Check certificate** again: it succeeds.

## 10. CA unavailable (optional)

With an open session, stop the CA (Ctrl+C in its terminal). The CA chip turns red: *Certificate
Authority unreachable*. Messages on the **existing session** still work. Click **End session** and
send again: the error is `ca_unavailable`, and nothing is sent. Start the CA again
(`uv run cipherlink ca --validity 120`); sending works. *Say:* "Without the CA nobody can start a new
session, because nothing could be verified. Already-authenticated sessions keep going."

## Closing points

- All of RSA, AES, SHA-256, HMAC and HKDF are our own code (`cipherlink/crypto_core`), and a test
  fails if anything imports a crypto library.
- Private keys never leave their owner.
- `uv run pytest` runs about 330 automated checks, including real CA and instance processes with
  real expiry.
- Limitations to volunteer: no forward secrecy (RSA key transport), no revocation, plain HTTP shows
  metadata.

## Quick reference

| Step | Command |
|---|---|
| Set up | `uv run cipherlink setup --force` |
| CA | `uv run cipherlink ca --validity 120` |
| Instances | `uv run cipherlink instance ahmad` / `uv run cipherlink instance martin` |
| Break / repair a certificate | `uv run cipherlink demo tamper martin` / `uv run cipherlink demo restore martin` |
| Tests | `uv run pytest` |
