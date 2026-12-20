"""Building, signing, parsing and verifying X.509 certificates and CSRs.

Division of labour:
  * asn1crypto turns Python values into DER bytes and back (encoding/parsing).
  * crypto_core.rsa computes and checks every signature (the cryptography).
"""

import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from asn1crypto import csr as asn1_csr
from asn1crypto import keys as asn1_keys
from asn1crypto import pem
from asn1crypto import x509 as asn1_x509

from ..crypto_core import rsa
from ..crypto_core.mathematical_operations import mod_inverse
from ..crypto_core.sha256 import sha256

SIGNATURE_ALGORITHM = "sha256_rsa"  # sha256WithRSAEncryption
MIN_KEY_BITS = 2048
MAX_KEY_BITS = 4096
CLOCK_SKEW = timedelta(seconds=30)
IDENTITY_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


# --- Errors: one class per reason a certificate or CSR can be refused ---------------------


class CertificateError(Exception):
    code = "invalid_certificate"


class MalformedCertificate(CertificateError):
    code = "malformed_certificate"


class UntrustedCertificate(CertificateError):
    code = "untrusted_certificate"


class InvalidSignature(CertificateError):
    code = "invalid_signature"


class CertificateExpired(CertificateError):
    code = "certificate_expired"


class CertificateNotYetValid(CertificateError):
    code = "certificate_not_yet_valid"


class IdentityMismatch(CertificateError):
    code = "identity_mismatch"


class InvalidKeyUsage(CertificateError):
    code = "invalid_key_usage"


class InvalidPublicKey(CertificateError):
    code = "invalid_public_key"


class InvalidCSR(Exception):
    code = "invalid_csr"


@dataclass(frozen=True)
class CertificateInfo:
    identity: str
    issuer: str
    serial: str  # hexadecimal
    not_before: datetime
    not_after: datetime
    public_key: rsa.PublicKey
    fingerprint: str  # SHA-256 of the DER certificate, hexadecimal

    def is_expired(self, now: datetime | None = None) -> bool:
        return (now or utcnow()) > self.not_after

    def to_public_dict(self) -> dict:
        return {
            "identity": self.identity,
            "issuer": self.issuer,
            "serial": self.serial,
            "not_before": self.not_before.isoformat(),
            "not_after": self.not_after.isoformat(),
            "fingerprint": self.fingerprint,
            "key_bits": self.public_key.n.bit_length(),
        }


def utcnow() -> datetime:
    return datetime.now(UTC)


def valid_identity(identity: str) -> bool:
    return isinstance(identity, str) and bool(IDENTITY_PATTERN.fullmatch(identity))


# --- Key encoding -------------------------------------------------------------------------


def _public_key_info(key: rsa.PublicKey) -> asn1_keys.PublicKeyInfo:
    return asn1_keys.PublicKeyInfo(
        {
            "algorithm": {"algorithm": "rsa"},
            "public_key": asn1_keys.RSAPublicKey({"modulus": key.n, "public_exponent": key.e}),
        }
    )


def _read_public_key(info: asn1_keys.PublicKeyInfo) -> rsa.PublicKey:
    if info.algorithm != "rsa":
        raise InvalidPublicKey("public key is not an RSA key")
    parsed = info["public_key"].parsed
    n, e = parsed["modulus"].native, parsed["public_exponent"].native
    if n <= 0 or n % 2 == 0 or not MIN_KEY_BITS <= n.bit_length() <= MAX_KEY_BITS:
        raise InvalidPublicKey(f"RSA modulus must be odd and {MIN_KEY_BITS}-{MAX_KEY_BITS} bits")
    if e != rsa.PUBLIC_EXPONENT:
        raise InvalidPublicKey("RSA public exponent must be 65537")
    return rsa.PublicKey(n, e)


def private_key_to_pem(key: rsa.PrivateKey) -> str:
    der = asn1_keys.PrivateKeyInfo(
        {
            "version": 0,
            "private_key_algorithm": {"algorithm": "rsa"},
            "private_key": asn1_keys.RSAPrivateKey(
                {
                    "version": "two-prime",
                    "modulus": key.n,
                    "public_exponent": key.e,
                    "private_exponent": key.d,
                    "prime1": key.p,
                    "prime2": key.q,
                    "exponent1": key.d % (key.p - 1),
                    "exponent2": key.d % (key.q - 1),
                    "coefficient": mod_inverse(key.q, key.p),
                }
            ),
        }
    ).dump()
    return pem.armor("PRIVATE KEY", der).decode()


def private_key_from_pem(text: str) -> rsa.PrivateKey:
    try:
        kind, _, der = pem.unarmor(text.encode())
        if kind != "PRIVATE KEY":
            raise ValueError
        k = asn1_keys.PrivateKeyInfo.load(der, strict=True)["private_key"].parsed.native
        key = rsa.PrivateKey(
            n=k["modulus"],
            e=k["public_exponent"],
            d=k["private_exponent"],
            p=k["prime1"],
            q=k["prime2"],
        )
        if key.p * key.q != key.n:
            raise ValueError
    except Exception:
        # Deliberately no detail: the input is secret.
        raise ValueError("private key file is corrupted") from None
    return key


# --- Creating CSRs and certificates -------------------------------------------------------


def create_csr(identity: str, key: rsa.PrivateKey) -> str:
    """Build a PKCS#10 request for `identity`, signed with `key` (proof of possession)."""
    info = asn1_csr.CertificationRequestInfo(
        {
            "version": "v1",
            "subject": asn1_x509.Name.build({"common_name": identity}),
            "subject_pk_info": _public_key_info(key.public_key),
            "attributes": [],
        }
    )
    request = asn1_csr.CertificationRequest(
        {
            "certification_request_info": info,
            "signature_algorithm": {"algorithm": SIGNATURE_ALGORITHM},
            "signature": rsa.sign(key, info.dump()),
        }
    )
    return pem.armor("CERTIFICATE REQUEST", request.dump()).decode()


def verify_csr(text: str) -> tuple[str, rsa.PublicKey]:
    """Return (identity, public key) if the CSR is well formed and its signature verifies."""
    try:
        kind, _, der = pem.unarmor(text.encode())
        if kind != "CERTIFICATE REQUEST":
            raise InvalidCSR("not a certificate request")
        request = asn1_csr.CertificationRequest.load(der, strict=True)
        info = request["certification_request_info"]
        subject = info["subject"].native
        identity = subject.get("common_name")
        algorithm = request["signature_algorithm"]["algorithm"].native
        signature = request["signature"].native
        public_key = _read_public_key(info["subject_pk_info"])
    except InvalidCSR:
        raise
    except InvalidPublicKey as exc:
        raise InvalidCSR(str(exc)) from None
    except Exception:
        raise InvalidCSR("certificate request could not be parsed") from None

    if len(subject) != 1 or not valid_identity(identity):
        raise InvalidCSR("subject must contain exactly one valid common name")
    if algorithm != SIGNATURE_ALGORITHM:
        raise InvalidCSR("unsupported signature algorithm")
    if not rsa.verify(public_key, info.dump(), signature):
        raise InvalidCSR("CSR signature is invalid (no proof of possession)")
    return identity, public_key


def _build_certificate(
    subject_cn: str,
    subject_key: rsa.PublicKey,
    issuer: asn1_x509.Name,
    signing_key: rsa.PrivateKey,
    not_before: datetime,
    not_after: datetime,
    is_ca: bool,
) -> str:
    def key_id(key: rsa.PublicKey) -> bytes:
        return sha256(_public_key_info(key)["public_key"].contents[1:])[:20]

    extensions = [
        {
            "extn_id": "basic_constraints",
            "critical": True,
            "extn_value": {"ca": is_ca, "path_len_constraint": 0 if is_ca else None},
        },
        {
            "extn_id": "key_usage",
            "critical": True,
            "extn_value": {"key_cert_sign", "crl_sign"}
            if is_ca
            else {"digital_signature", "key_encipherment"},
        },
        {"extn_id": "key_identifier", "critical": False, "extn_value": key_id(subject_key)},
        {
            "extn_id": "authority_key_identifier",
            "critical": False,
            "extn_value": {"key_identifier": key_id(signing_key.public_key)},
        },
    ]
    if not is_ca:
        extensions.append(
            {
                "extn_id": "subject_alt_name",
                "critical": False,
                "extn_value": [asn1_x509.GeneralName("dns_name", subject_cn)],
            }
        )

    def time_value(moment: datetime) -> asn1_x509.Time:
        return asn1_x509.Time({"utc_time": moment.replace(microsecond=0)})

    subject = asn1_x509.Name.build({"common_name": subject_cn})
    tbs = asn1_x509.TbsCertificate(
        {
            "version": "v3",
            "serial_number": secrets.randbits(120) + 1,
            "signature": {"algorithm": SIGNATURE_ALGORITHM},
            "issuer": subject if is_ca else issuer,
            "validity": {"not_before": time_value(not_before), "not_after": time_value(not_after)},
            "subject": subject,
            "subject_public_key_info": _public_key_info(subject_key),
            "extensions": extensions,
        }
    )
    certificate = asn1_x509.Certificate(
        {
            "tbs_certificate": tbs,
            "signature_algorithm": {"algorithm": SIGNATURE_ALGORITHM},
            "signature_value": rsa.sign(signing_key, tbs.dump()),
        }
    )
    return pem.armor("CERTIFICATE", certificate.dump()).decode()


def create_root_certificate(name: str, key: rsa.PrivateKey, days: int = 3650) -> str:
    now = utcnow()
    return _build_certificate(
        name, key.public_key, None, key, now - CLOCK_SKEW, now + timedelta(days=days), is_ca=True
    )


def issue_certificate(
    identity: str,
    subject_key: rsa.PublicKey,
    ca_certificate: str,
    ca_key: rsa.PrivateKey,
    validity_seconds: int,
) -> str:
    ca_cert = _load(ca_certificate)
    now = utcnow()
    not_after = min(
        now + timedelta(seconds=validity_seconds),
        ca_cert["tbs_certificate"]["validity"]["not_after"].native,
    )
    return _build_certificate(
        identity, subject_key, ca_cert.subject, ca_key, now - CLOCK_SKEW, not_after, is_ca=False
    )


# --- Parsing and verification -------------------------------------------------------------


def _load(text: str) -> asn1_x509.Certificate:
    try:
        kind, _, der = pem.unarmor(text.encode())
        if kind != "CERTIFICATE":
            raise ValueError
        certificate = asn1_x509.Certificate.load(der, strict=True)
        certificate.native  # noqa: B018 - force full parsing now, so errors surface here
    except Exception:
        raise MalformedCertificate("certificate could not be parsed") from None
    return certificate


def _info(certificate: asn1_x509.Certificate) -> CertificateInfo:
    tbs = certificate["tbs_certificate"]
    identity = certificate.subject.native.get("common_name")
    if not isinstance(identity, str):
        raise MalformedCertificate("certificate subject has no single common name")
    return CertificateInfo(
        identity=identity,
        issuer=str(certificate.issuer.native.get("common_name")),
        serial=format(tbs["serial_number"].native, "x"),
        not_before=tbs["validity"]["not_before"].native,
        not_after=tbs["validity"]["not_after"].native,
        public_key=_read_public_key(tbs["subject_public_key_info"]),
        fingerprint=sha256(certificate.dump()).hex(),
    )


def read_unverified(text: str) -> CertificateInfo:
    """Parse a certificate for display or bookkeeping. Says nothing about whether to trust it."""
    return _info(_load(text))


def _check_signature(certificate: asn1_x509.Certificate, signer: rsa.PublicKey) -> None:
    tbs = certificate["tbs_certificate"]
    if (
        certificate["signature_algorithm"]["algorithm"].native != SIGNATURE_ALGORITHM
        or tbs["signature"]["algorithm"].native != SIGNATURE_ALGORITHM
    ):
        raise InvalidSignature("unsupported certificate signature algorithm")
    if not rsa.verify(signer, tbs.dump(), certificate["signature_value"].native):
        raise InvalidSignature("CA signature on the certificate is invalid")


def _check_validity(info: CertificateInfo, now: datetime, what: str) -> None:
    if now < info.not_before:
        raise CertificateNotYetValid(f"{what} is not valid until {info.not_before.isoformat()}")
    if now > info.not_after:
        raise CertificateExpired(f"{what} expired at {info.not_after.isoformat()}")


def verify_certificate(
    text: str,
    trust_anchor: str,
    expected_identity: str,
    now: datetime | None = None,
    allow_expired: bool = False,
) -> CertificateInfo:
    """Fully verify an endpoint certificate against the locally configured root certificate.

    Returns the certificate's details, including its public key, only if every check
    passes; otherwise raises a CertificateError subclass naming the failed check.
    `allow_expired` exists for one caller: the CA authenticating a renewal request.
    """
    now = now or utcnow()
    root = _load(trust_anchor)
    root_info = _info(root)
    _check_signature(root, root_info.public_key)
    _check_validity(root_info, now, "trusted root certificate")

    certificate = _load(text)
    # 1. Issued by the CA we trust, and 2. really signed by its key.
    if certificate.issuer != root.subject:
        raise UntrustedCertificate("certificate was not issued by the trusted CA")
    try:
        _check_signature(certificate, root_info.public_key)
    except InvalidSignature:
        raise InvalidSignature(
            "CA signature on the certificate is invalid (forged, altered, or from another CA)"
        ) from None

    # 3. An end-entity certificate, allowed to sign and to receive encrypted keys.
    constraints = certificate.basic_constraints_value
    if constraints is None or constraints["ca"].native:
        raise InvalidKeyUsage("certificate is not an end-entity certificate")
    usage = certificate.key_usage_value
    if usage is None or not {"digital_signature", "key_encipherment"} <= usage.native:
        raise InvalidKeyUsage("certificate does not permit digital signature and key encipherment")
    understood = {"basic_constraints", "key_usage", "subject_alt_name"}
    if not certificate.critical_extensions <= understood:
        raise InvalidKeyUsage("certificate has an unrecognised critical extension")

    info = _info(certificate)
    # 4. Belongs to the party we intended to talk to.
    if info.identity != expected_identity:
        raise IdentityMismatch(
            f"certificate belongs to '{info.identity}', but '{expected_identity}' was expected"
        )
    # 5. Inside its validity period.
    try:
        _check_validity(info, now, f"certificate of '{info.identity}'")
    except CertificateExpired:
        if not allow_expired:
            raise
    return info
