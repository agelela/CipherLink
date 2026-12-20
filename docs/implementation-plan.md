# Implementation plan and technical decisions

Written before development started; kept as the record of *why* the project looks the way it does.

## Starting state

The project directory contained only `Project.pdf`. There was no code, configuration or
documentation to reuse.

## Technology choices

| Technology | Responsible for | Why it fits | Simpler alternative? |
|---|---|---|---|
| Python 3.13 (3.12+ supported) | Everything on the server side | Allowed by the PDF, built-in big integers, readable for a viva | None that is simpler |
| FastAPI 0.168 + Pydantic 2.14 | HTTP routes, request validation | Declarative validation gives malformed-request handling almost for free | `http.server` needs no dependency but means hand-writing routing and validation |
| Uvicorn 0.58 | Running the HTTP servers | Standard ASGI server for FastAPI | No |
| httpx 0.29 | Outgoing HTTP calls | Clean timeouts and error types; also powers FastAPI's test client | `urllib`, with clumsier error handling |
| asn1crypto 1.5.1 | DER/PEM encoding and parsing of X.509 and CSRs | It is an ASN.1 codec only and performs **no signing or verification**, so every cryptographic operation stays ours | Hand-writing DER: much more code, no educational payoff. Feature-complete but not frequently released |
| HTML + CSS + vanilla JavaScript | GUI | No build step, no Node.js | Tkinter, which is harder to make clear and pleasant to demo |
| JSON + PEM files | Local storage | Inspectable during a demo, no database | SQLite, unnecessary at this size |
| pytest 9.2 | Tests | Standard | `unittest`, more verbose |
| `cryptography` 51 | **Tests only**, as an independent oracle | Proves our RSA signatures and certificates are accepted by a real implementation. Never imported by the application | Trusting our own code to check itself |
| Ruff 0.17 | Lint and formatting | One fast tool for both | |
| uv + `pyproject.toml` | Environment and locked dependencies | One-command reproducible install | venv + pip also works |

## Algorithm choices

### RSA rather than Diffie-Hellman

| Criterion | RSA | Diffie-Hellman |
|---|---|---|
| Implementation complexity | One primitive covers certificates, CSRs and key transport | DH **plus** a separate signature algorithm, because DH cannot sign |
| Correctness requirements | Padding must be right (OAEP, PKCS#1 v1.5 signatures) | Parameter and public-value validation, plus everything the signature scheme needs |
| Certificate integration | Natural: `rsaEncryption` keys, `sha256WithRSAEncryption` | Awkward: a DH key cannot sign its own CSR (no proof of possession) |
| Demonstration | Easy to narrate | More moving parts |
| Educational value | Primes, Euler/CRT, padding, signatures | Forward secrecy, discrete log |
| Fit with workflow | "Extract B's public key, encrypt the session key to it" matches the PDF directly | Fits, with an extra authenticated round trip |

**Selected: RSA-2048 with key transport.** The cost is no forward secrecy, listed as a limitation.

### AES-128 rather than DES

DES has a 56-bit effective key and is brute-forceable. **Selected: AES-128-CBC + PKCS#7 +
HMAC-SHA-256, Encrypt-then-MAC.** SHA-256, HMAC and HKDF are also written from scratch, so the
application does not use `hashlib` or `hmac` at all.

## Protocol decisions

1. **One session per direction.** A→B is one signed handshake and one pair of keys; B's first reply
   runs the same handshake B→A. This makes "the same checks in the opposite direction" literal.
2. **Signed handshake.** The initiator signs the whole handshake; the responder fetches the
   initiator's certificate from the CA and verifies it before touching the wrapped key. The
   responder signs its acceptance, so both sides authenticate each other.
3. **Replay protection.** Handshakes carry a timestamp and a random session ID; messages carry a
   strictly increasing sequence number covered by the MAC.
4. **Enrollment authorization.** Per-identity one-time token, provisioned out of band. The token is
   never sent: the client sends HMAC(token, CSR), which also binds the token to that exact CSR.
5. **Renewal authorization.** Signed with the private key of the most recently issued certificate
   for that identity, even if that certificate has expired.
6. **CA unavailable.** No new session can be created in either direction (fail closed). A session
   established earlier keeps working until it expires or either certificate expires. No
   certificate cache is used for new sessions.

## Deviations from the suggested layout

- The crypto package is called `crypto_core`. A top-level package named `cryptography` would shadow
  the well-known library of that name (which the tests import).
- Everything lives in one installable package, `cipherlink`, with sub-packages
  `crypto_core`, `pki`, `ca`, `instance`.
- There is no `diffie_hellman.py`: only one public-key algorithm is required.

## Build order

1. Crypto core, tested against FIPS / NIST / RFC vectors
2. X.509 layer and CA, tested incl. cross-verification with `cryptography`
3. Instance logic and HTTP APIs
4. Web GUI for instances, status page for the CA
5. Integration and security tests against real running processes
6. Manual end-to-end run in a browser
7. Documentation and final traceability pass
