# Requirements traceability

Every requirement in `Project.pdf` (all four pages, including the *Additional Implementation Notes*),
with where it is implemented and the test that checks it. Test names are in `tests/`; `msg` =
`test_messaging.py`, `pki` = `test_pki.py`, `cert` = `test_certificates.py`, `int` =
`test_integration.py`, `pk` = `test_public_key.py`, `sym` = `test_symmetric_encryption.py`,
`integ` = `test_integrity.py`.

**Status legend.** *Done*: implemented and the listed test was run and passed. *Done (note)*:
implemented and tested, with a limitation stated in the note. *Manual*: verified by hand in a real
browser, not by an automated test; said so explicitly. Nothing is marked Done without a passing test or an
explicit "Manual".

Final full-suite result recorded in [Verification](#verification-record) at the end.

## A. Mandatory requirements from Project.pdf

### Overview and Key Features (p.1)

| Requirement | Source | Implementation | Test | Status |
|---|---|---|---|---|
| Two instances exchange encrypted messages over HTTP | p1 Overview, Key Features | `instance/app.py` `POST /messages`, `instance/messaging.py` | `int::test_ahmad_to_martin_and_martin_reply`, `msg::test_a_to_b` | Done |
| Key exchange with RSA **or** Diffie-Hellman (one) | p1 Key Features | RSA-OAEP key transport: `crypto_core/rsa.py`, `messaging._handshake` | `pk` (all), `msg::test_both_sides_derive_identical_keys` | Done |
| Message encryption with AES **or** DES (one) | p1 Key Features | AES-128-CBC: `crypto_core/aes.py` | `sym` (all), FIPS 197 / SP 800-38A vectors | Done |
| Cryptography implemented from scratch in Python/C#, no external libraries for core encryption | p1 Overview, Key Features | `crypto_core/` (RSA, AES, SHA-256, HMAC, HKDF, number theory) | `test_from_scratch.py` (imports, no `hashlib`/`hmac`, no 3-arg `pow`, no `random`) | Done |
| Protect integrity and confidentiality in transit | p1 Key Features | Encrypt-then-MAC: `crypto_core/authenticated_encryption.py` | `integ::test_modified_*`, `test_mac_is_checked_before_any_decryption`, `msg::test_tampered_message`, `int::test_the_message_on_the_wire_is_encrypted` | Done |
| Authenticate public keys used in key establishment through CA-signed certificates | p1 Key Features | `pki/certificates.verify_certificate`, `Identity.fetch_peer_certificate` | `cert` (verification cases), `msg::test_peer_certificate_*` | Done |
| Separate CA issues, signs, renews and provides certificates | p1 Key Features | `ca/authority.py`, `ca/app.py`; own process via `cipherlink ca` | `pki` (all), `int::test_all_services_are_running_as_separate_processes` | Done |
| Instance checks for a valid certificate at initialization; requests one if missing or expired | p1 Key Features | `Identity.ensure_certificate`, startup in `instance/app.py` | `msg::test_startup_enrolls_when_no_certificate_exists`, `test_startup_renews_an_expired_certificate`, `int::test_restart_with_an_expired_certificate_renews_at_startup` | Done |
| Before communicating, retrieve recipient's certificate; verify CA signature, validity period, recipient identity; extract key | p1 Key Features | `Identity.fetch_peer_certificate` | `msg::test_peer_certificate_expired / _for_someone_else / _from_untrusted_ca / _with_invalid_signature`, `msg::test_a_to_b` | Done |
| Important note: each member is aware of all functions or implements a core one | p1 Important Note | Process requirement, not software; the docs are written to support it | n/a | N/A (team process) |
| CA is the trusted third party; endpoints keep their own private keys; private keys never sent to the CA or other instances | p1 Important Note | keys generated in `Identity.key`; CSR carries only the public key; request models forbid extra fields | `cert::test_csr_does_not_contain_private_key`, `msg::test_private_keys_never_appear_in_any_request`, `int::test_the_ca_never_received_a_private_key_and_holds_no_instance_keys`, `pki::test_malformed_or_incomplete_enrollment_body` | Done |

### Functional requirement 1: initialization and enrollment (p.1-2)

| Requirement | Source | Implementation | Test | Status |
|---|---|---|---|---|
| Each instance generates its key pair | p1 FR1 | `Identity.key` → `rsa.generate_keypair` | `msg::test_startup_generates_a_key_pair_when_none_exists`, `pk::test_keypair_is_mathematically_consistent` | Done |
| Instances communicate over a pre-configured HTTP endpoint | p1 FR1 | `config.json` (`host`, `port`, `peers`, `ca_url`) | `int` (all, real ports from config), `cli` `test_setup_creates_ca_and_provisions_trust` | Done |
| Check for a locally stored certificate and whether it is currently valid | p1 FR1 | `Identity.status` | `msg::test_valid_certificate_is_reused_on_restart`, `test_startup_enrolls_...` | Done |
| No certificate → create CSR with identity + public key and submit to CA | p2 FR1 | `pki.create_csr`, `Identity._enroll` | `cert::test_csr_contains_identity_and_public_key`, `pki::test_successful_enrollment` | Done |
| Expired certificate → renewal request to the CA | p2 FR1 | `Identity._renew` | `msg::test_startup_renews_an_expired_certificate`, `int::test_certificate_expiry_renewal_and_rejection_of_an_expired_peer` | Done |
| CA validates enrollment/renewal and, if approved, signs and issues an X.509 certificate binding identity to key | p2 FR1 | `CertificateAuthority.enroll / renew`, `pki.issue_certificate` | `pki::test_successful_enrollment`, `test_successful_renewal`, `cert::test_issued_certificate_is_accepted_by_reference_implementation` | Done |
| Instance securely stores its certificate and private key locally | p2 FR1 | `storage.write_text(..., secret=True)` (atomic write, owner-only permissions) | `int::test_both_instances_enrolled_and_hold_valid_certificates` | Done (note: protected by file permissions; **not encrypted at rest**) |

### Functional requirement 2: key exchange and certificate verification (p.2)

| Requirement | Source | Implementation | Test | Status |
|---|---|---|---|---|
| A requests B's certificate from the CA using B's registered identity | p2 FR2 | `Identity.fetch_peer_certificate` → `GET /certificates/{id}` | `msg::test_b_replies_to_a_with_its_own_verified_session` (traffic assertions) | Done |
| CA returns the corresponding certificate | p2 FR2 | `CertificateAuthority.get_certificate` | `pki::test_successful_retrieval` | Done |
| A verifies the certificate signature with the configured trust anchor | p2 FR2 | `verify_certificate` (checks 3-4) | `cert::test_altered_signature`, `test_untrusted_issuer`, `test_rogue_ca_with_the_same_name` | Done |
| A checks the validity period | p2 FR2 | `verify_certificate` (check 8) | `cert::test_expired`, `test_not_yet_valid`, `msg::test_peer_certificate_expired` | Done |
| A confirms the certificate identity matches the intended recipient | p2 FR2 | `verify_certificate` (check 7) | `cert::test_identity_mismatch`, `msg::test_peer_certificate_for_someone_else` | Done |
| On success A extracts B's public key | p2 FR2 | `CertificateInfo.public_key` (returned only by verification) | `cert::test_valid_certificate_yields_public_key` | Done |
| Instances use the verified public-key information in the selected mechanism | p2 FR2 | `rsa.oaep_encrypt(peer_cert.public_key, ...)` in `_handshake` | `msg::test_both_sides_derive_identical_keys` | Done |
| Both instances compute a shared secret or exchange a symmetric key | p2 FR2 | key **exchange (transport)**: master secret → HKDF on both sides | `msg::test_both_sides_derive_identical_keys`, `test_directions_use_different_keys` | Done |
| Verification failure → reject and abort | p2 FR2 | every `CertificateError` aborts `send` before any key is generated or sent | `msg::assert_send_aborted` (no request reaches the peer), `int::test_invalid_certificate_is_rejected_and_nothing_is_sent` | Done |

### Functional requirement 3: message encryption and transmission (p.2)

| Requirement | Source | Implementation | Test | Status |
|---|---|---|---|---|
| Sender encrypts with AES using the exchanged key | p2 FR3 | `Messenger._transmit` → `authenticated_encryption.encrypt` | `sym::test_message_roundtrip`, `msg::test_a_to_b` | Done |
| Encrypted message sent as HTTP POST to the receiver's endpoint | p2 FR3 | `POST /messages` | `msg::test_plaintext_never_appears_in_traffic`, `int::test_the_message_on_the_wire_is_encrypted` | Done |
| Receiver decrypts with the shared key | p2 FR3 | `Messenger.accept_message` | `msg::test_a_to_b`, `int::test_ahmad_to_martin_and_martin_reply` | Done |

### Functional requirement 4: error handling (p.2)

| Requirement | Source | Implementation | Test | Status |
|---|---|---|---|---|
| Handle malformed requests | p2 FR4 | Pydantic models (`extra="forbid"`, patterns, lengths) + `errors.py` | `msg::test_malformed_requests`, `test_invalid_base64`, `pki::test_malformed_or_incomplete_enrollment_body`, `test_body_that_is_not_json`, `int::test_malformed_requests_over_real_http` | Done |
| Handle key mismatches | p2 FR4 | OAEP failure → `key_mismatch`; key confirmation → `key_mismatch` | `msg::test_session_key_encrypted_to_the_wrong_key`, `test_forged_handshake_answer_is_rejected_by_the_initiator`, `test_handshake_for_an_old_recipient_certificate` | Done |
| Handle missing certificates | p2 FR4 | `404 certificate_not_found` | `pki::test_unknown_identity`, `msg::test_peer_certificate_missing`, `int::test_unknown_recipient_and_missing_certificate` | Done |
| Handle expired certificates | p2 FR4 | `CertificateExpired` | `cert::test_expired`, `msg::test_peer_certificate_expired`, `int::test_certificate_expiry_...` | Done |
| Handle invalid certificates | p2 FR4 | `MalformedCertificate`, `InvalidSignature`, `InvalidKeyUsage`, `InvalidPublicKey` | `cert::test_malformed_certificate`, `test_altered_*`, `test_ca_certificate_cannot_be_used_as_endpoint_certificate` | Done |
| Handle untrusted certificates | p2 FR4 | `UntrustedCertificate` | `cert::test_untrusted_issuer`, `msg::test_peer_certificate_from_untrusted_ca` | Done |
| Handle certificate retrieval failures | p2 FR4 | `502 certificate_retrieval_failed`, `503 ca_unavailable` | `msg::test_certificate_retrieval_failure`, `test_ca_down_blocks_new_sessions` | Done |
| Handle rejected enrollment and renewal | p2 FR4 | `403 enrollment_rejected`, `403/409 renewal_rejected`, surfaced by the instance | `pki::test_wrong_token`, `test_renewal_signed_by_someone_else`, `msg::test_rejected_enrollment`, `test_rejected_renewal` | Done |
| Return appropriate HTTP status codes | p2 FR4 | `errors.py`, per-route codes listed in `docs/api.md` | status codes asserted in `pki`, `msg`, `int` | Done |

### Non-functional requirements (p.2)

| Requirement | Source | Implementation | Test / evidence | Status |
|---|---|---|---|---|
| Performance: efficient for small text messages | p2 NFR | AES tables for GF multiplication, CRT RSA, session reuse | `scripts/benchmark.py` → `docs/benchmark-output.txt`: short message encrypt < 1 ms; ~26 ms per message end to end over real HTTP | Done (measured; the PDF sets no numeric target) |
| Keep certificate retrieval and verification overhead reasonable | p2 NFR | one retrieval + one verification per session, not per message | benchmark: full certificate verification ≈ 8 ms; first message including both certificate checks and handshake ≈ 140 ms | Done (measured) |
| Reliability: successful delivery signalled with HTTP codes | p2 NFR | `201 delivered`, errors as above | `msg::test_genuine_message_accepted`, `int` | Done |
| Handle CA unavailability and certificate-management failures | p2 NFR | `503 ca_unavailable`; fail closed for new sessions; open sessions continue | `msg::test_ca_down_*`, `int::test_ca_unavailability` | Done |
| Security: strong encryption (128-bit AES) | p2 NFR | AES-128 | `sym` | Done |
| Certificate validation completed before trusting a recipient's public key | p2 NFR | the key is returned only by `verify_certificate` | `msg::assert_send_aborted` | Done |

### Technical requirements (p.2-3)

| Requirement | Source | Implementation | Test / evidence | Status |
|---|---|---|---|---|
| Python or C# | p2 Technical | Python (3.12+, run on 3.15.0) | n/a | Done |
| HTTP between instances and for the CA API | p2 Technical | FastAPI / httpx | `int` (real HTTP between three processes) | Done |
| RSA or DH (choose one) | p2 Technical | RSA-2048 | `pk` | Done |
| AES or DES (choose one) | p3 Technical | AES-128 | `sym` | Done |
| X.509 digital certificates | p3 Technical | `pki/certificates.py` (v3, key usage, basic constraints) | `cert::test_certificate_fields`, `test_issued_certificate_is_accepted_by_reference_implementation` | Done |
| Certificate Signing Requests | p3 Technical | `create_csr`, `verify_csr` (PKCS#10) | `cert::test_csr_*` (incl. acceptance by the reference implementation) | Done |
| Separate CA component: signing, issuance, renewal, retrieval | p3 Technical | `cipherlink/ca/` | `pki` | Done |
| CA public key / root certificate provisioned through trusted initial configuration | p3 Technical | `cipherlink setup` copies `ca.crt` to `data/<name>/trusted_ca.crt` | `cli::test_setup_creates_ca_and_provisions_trust` | Done |

### Project workflow and sample flow (p.3-4)

| Requirement | Source | Implementation | Test | Status |
|---|---|---|---|---|
| Initialize the CA and generate its key pair | p3 Workflow 1.1, p4 Sample 1.1 | `CertificateAuthority.initialize` | `pki::test_initialize_creates_key_and_self_signed_root` | Done |
| Provision the CA key/root certificate to all instances through trusted configuration | p3 Workflow 1.2 | `cli.cmd_setup` | `cli::test_setup_creates_ca_and_provisions_trust` | Done |
| Instances generate key pairs and check for a valid certificate | p3 Workflow 1.3 | `Identity` | `msg::test_startup_*` | Done |
| CSR (or renewal request) to the CA; CA validates, signs, issues; instance stores | p3 Workflow 1.4-1.6; p4 Sample 1.2-1.5 | enrollment/renewal paths | `pki`, `msg::test_startup_*`, `int::test_both_instances_enrolled_...` | Done |
| A wants B: request, receive, verify certificate, extract key; stop on failure | p3 Workflow 2; p4 Sample 2.1-2.5 | `fetch_peer_certificate` | `msg::test_peer_certificate_*`, `int::test_invalid_certificate_is_rejected_...` | Done |
| RSA key exchange, both have the symmetric key, A encrypts, POST, B decrypts | p3 Workflow 3; p4 Sample 2.6, 3 | `_handshake`, `_transmit`, `accept_*` | `msg::test_a_to_b`, `test_both_sides_derive_identical_keys` | Done |

### Deliverables (p.3-4)

| Requirement | Source | Implementation | Test / evidence | Status |
|---|---|---|---|---|
| Source: RSA and AES implementations | p3 Deliverables | `crypto_core/rsa.py`, `aes.py` | `pk`, `sym` | Done |
| Source: HTTP client-server communication | p3 Deliverables | `instance/`, `ca/` | `int` | Done |
| Simple graphical interface for using an instance | p3 Deliverables | `instance/static/` (+ `ca/static/` status page) | `int::test_gui_is_served_and_local_only`, `msg::test_ui_*` for its API; **behaviour (sending, receiving, renewal, errors) verified by hand in a real browser, no automated browser test** | Done (Manual for the UI itself) |
| CA component: key generation, CSR processing, signing and issuance, renewal, retrieval | p3 Deliverables | `ca/authority.py` | `pki` | Done |
| Endpoint: enrollment, local certificate and key storage, certificate verification, public-key extraction | p3-4 Deliverables | `instance/identity.py`, `pki/certificates.py` | `msg`, `cert` | Done |
| Documentation: cryptographic algorithm implementation | p4 Deliverables | `docs/cryptography.md` | reviewed against the code | Done |
| Documentation: PKI architecture and certificate lifecycle (enrollment, renewal, retrieval, verification) | p4 Deliverables | `docs/pki.md`, `docs/architecture.md` | reviewed against the code | Done |
| Documentation: setup instructions for the CA and instances | p4 Deliverables | `README.md` | the commands were run as written | Done |
| Documentation: examples of sending and receiving | p4 Deliverables | `docs/api.md`, `docs/demonstration.md` | the example commands were run as written | Done |

### Additional Implementation Notes (p.4)

| Requirement | Source | Implementation | Test | Status |
|---|---|---|---|---|
| CA key/root must be trusted and configured in advance; **no blind trust of a CA key downloaded unauthenticated** | p4 Notes | No API or code path fetches the root; `Identity.trust_anchor` is read from disk only | `cli::test_setup_creates_ca_and_provisions_trust`; design review: `grep` finds no CA-key download | Done |
| CA validates that an endpoint is authorized to request a certificate for its claimed identity | p4 Notes | one-time token, `HMAC(token, CSR)` proof, registered identities only | `pki::test_wrong_token`, `test_unregistered_identity`, `test_token_for_one_identity_cannot_claim_another`, `test_proof_is_bound_to_the_csr` | Done |
| Standard libraries may be used for X.509/CSR encoding/parsing; core algorithms from scratch | p4 Notes | asn1crypto confined to `pki/certificates.py`, used for encoding only | `test_from_scratch::test_asn1crypto_is_used_only_for_encoding` | Done |

## B. Additional engineering measures (not required by the PDF)

| Measure | Reason | Implementation | Test | Status |
|---|---|---|---|---|
| SHA-256, HMAC, HKDF from scratch | signatures and integrity need them; keeps "from scratch" unambiguous | `crypto_core/` | `integ` (FIPS/RFC vectors) | Done |
| OAEP and PKCS#1 v1.5 padding | textbook RSA is insecure | `crypto_core/rsa.py` | `pk` (incl. byte-for-byte agreement with an independent implementation) | Done |
| RSA blinding and CRT fault check | timing and fault attacks | `rsa.private_operation` | `pk::test_crt_matches_direct_exponentiation` | Done |
| Encrypt-then-MAC with the MAC verified first | prevents tampering and padding oracles | `authenticated_encryption.py` | `integ::test_mac_is_checked_before_any_decryption` | Done |
| Signed handshake with mutual certificate verification and key confirmation | otherwise an attacker could substitute the session key | `messaging.py` | `msg::test_unsigned_key_substitution`, `test_handshake_signed_by_the_wrong_key`, `test_forged_handshake_answer_...` | Done |
| Replay protection (handshake IDs + timestamps; message sequence numbers) | a captured valid request must not work twice | `messaging.py` | `msg::test_replayed_handshake`, `test_replayed_message`, `int::test_tampered_and_replayed_messages_over_real_http` | Done |
| Enrollment token never sent (HMAC proof bound to the CSR) | transport is plain HTTP | `authority.enrollment_proof` | `msg::test_enrollment_token_is_never_transmitted`, `pki::test_proof_is_bound_to_the_csr` | Done |
| Renewal signed with the current key, timestamped, only the latest certificate renewable | stop stolen/old certificates being used | `CertificateAuthority.renew` | `pki::test_renewal_*` | Done |
| X.509 key usage and basic-constraints checks | an endpoint certificate must not act as a CA | `verify_certificate` | `cert::test_ca_certificate_cannot_be_used_as_endpoint_certificate` | Done |
| GUI API restricted to loopback, Host-header and CSRF checks | the plaintext inbox must not be readable from the network | `instance/app.local_only` | `msg::test_ui_api_is_refused_from_a_non_loopback_client`, `test_ui_rejects_a_foreign_host_header`, `test_ui_post_without_csrf_header` | Done |
| Corrupt local files reported, never silently overwritten | avoids destroying an identity | `Identity.status`, `storage.py` | `msg::test_corrupted_private_key_is_reported_not_replaced`, `test_corrupted_own_certificate_blocks_sending` | Done |
| Atomic writes; owner-only file permissions for secrets | crash safety; confidentiality of key files | `storage.py` | exercised by every test that writes state; permission effect checked by reading the code only | Done (note: permission tightening is best-effort and was not asserted by a test) |
| Secrets excluded from logs, GUI state and errors | privacy | `repr=False` on key fields, `errors.py` | `msg::test_ui_state_contains_no_secrets`, `pk::test_private_values_are_not_in_repr`, `pki::test_status_shows_lifecycle_and_no_secrets`, `int::test_activity_log_shows_the_protocol_steps_and_no_secrets` | Done |
| Demo helpers (`cipherlink demo tamper/restore`) and `scripts/attack_demo.py` | make failure cases demonstrable | `cli.py`, `scripts/` | `cli::test_tamper_always_breaks_the_signature_and_nothing_else`, `int::test_invalid_certificate_is_rejected_...`; attack script run by hand | Done |

## C. Items that are deliberately not implemented

| Item | Why |
|---|---|
| Diffie-Hellman | only one public-key algorithm is required; RSA chosen (see `implementation-plan.md`) |
| DES | only one symmetric cipher is required; AES-128 chosen |
| Certificate revocation (CRL/OCSP) | not required; listed as a limitation |
| Forward secrecy | not provided by RSA key transport; listed as a limitation |
| Encryption of private keys at rest | not required; file permissions used; listed as a limitation |
| Automated browser (UI) tests | the GUI was verified by hand; its API and static serving are tested |

## Verification record

Recorded at the end of development (Python 3.15.0, Windows 11):

| Check | Result |
|---|---|
| `uv run pytest` | **332 passed**, 0 failed, 106.7 s (unit 125 + PKI 31 + CA 33 + messaging 73 + integration 16 + CLI 5 + from-scratch guards 49 = 332) |
| `uv run ruff check .` and `ruff format --check .` | clean |
| `Project.pdf` SHA-256 before and after | identical (`2b6d6fe2a0d99bf8f07eb15b30ee9f360157288c3ec75a0064b3fbd827d5bd9d`) |
| Real run in a browser | CA + 2 instances as separate processes: enrollment, messaging in both directions, live expiry, automatic and manual renewal, refusal of an expired peer, tampered-certificate rejection |
| Documented commands | PowerShell example in `docs/api.md` and `scripts/attack_demo.py` run as written |
