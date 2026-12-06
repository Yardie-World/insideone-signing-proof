"""X.509 certificate authority used by the signing-workflow proof.

This is a lab CA: keys are generated in-process and kept on disk only for the
demo. A production deployment would place the issuing key in an HSM and keep
the root offline (see docs/pki-design.md in the submission pack).
"""

from __future__ import annotations

import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ORGANIZATION = "insideOne Proof Demo"

# id-kp-documentSigning, ETSI EN 319 412-5
DOCUMENT_SIGNING_OID = x509.ObjectIdentifier("1.3.6.1.5.5.7.3.36")


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def as_naive_utc(value: dt.datetime) -> dt.datetime:
    """cryptography's builder expects naive UTC datetimes."""
    if value.tzinfo is None:
        return value
    return value.astimezone(dt.timezone.utc).replace(tzinfo=None)


def _name(common_name: str, email: str | None = None) -> x509.Name:
    attributes = [
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORGANIZATION),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ]
    if email:
        attributes.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, email))
    return x509.Name(attributes)


def generate_key(key_size: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


class Issued:
    """A certificate together with the private key that was just generated."""

    __slots__ = ("cert", "key")

    def __init__(self, cert: x509.Certificate, key: rsa.RSAPrivateKey) -> None:
        self.cert = cert
        self.key = key

    @property
    def public_key(self) -> rsa.RSAPublicKey:
        return self.key.public_key()

    def __repr__(self) -> str:
        return f"Issued(subject={self.cert.subject.rfc4514_string()!r})"


def create_root_ca(
    common_name: str = "Proof Demo Root CA R1",
    *,
    days: int = 3650,
    key_size: int = 2048,
) -> Issued:
    key = generate_key(key_size)
    now = utcnow()
    subject = _name(common_name)

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(as_naive_utc(now - dt.timedelta(minutes=5)))
        .not_valid_after(as_naive_utc(now + dt.timedelta(days=days)))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return Issued(cert, key)


def create_intermediate(
    root: Issued,
    common_name: str = "Proof Demo Issuing CA R1",
    *,
    days: int = 1825,
    key_size: int = 2048,
) -> Issued:
    key = generate_key(key_size)
    now = utcnow()

    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(common_name))
        .issuer_name(root.cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(as_naive_utc(now - dt.timedelta(minutes=5)))
        .not_valid_after(as_naive_utc(now + dt.timedelta(days=days)))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root.public_key),
            critical=False,
        )
        .sign(root.key, hashes.SHA256())
    )
    return Issued(cert, key)


def issue_signer(
    issuer: Issued,
    common_name: str,
    email: str,
    *,
    days: int = 365,
    key_size: int = 2048,
    not_before: dt.datetime | None = None,
    not_after: dt.datetime | None = None,
    crl_url: str | None = None,
) -> Issued:
    """Issue an end-entity certificate allowed to sign documents."""
    key = generate_key(key_size)
    now = utcnow()
    start = not_before or (now - dt.timedelta(minutes=5))
    end = not_after or (now + dt.timedelta(days=days))

    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(common_name, email))
        .issuer_name(issuer.cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(as_naive_utc(start))
        .not_valid_after(as_naive_utc(end))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                # content_commitment is the non-repudiation bit.
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [DOCUMENT_SIGNING_OID, ExtendedKeyUsageOID.EMAIL_PROTECTION]
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name(email)]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key),
            critical=False,
        )
    )

    if crl_url:
        builder = builder.add_extension(
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        full_name=[x509.UniformResourceIdentifier(crl_url)],
                        relative_name=None,
                        reasons=None,
                        crl_issuer=None,
                    )
                ]
            ),
            critical=False,
        )

    return Issued(builder.sign(issuer.key, hashes.SHA256()), key)


def certificate_email(cert: x509.Certificate) -> str | None:
    """Best-effort identity extraction: SAN rfc822Name first, then subject email."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        emails = san.get_values_for_type(x509.RFC822Name)
        if emails:
            return emails[0]
    except x509.ExtensionNotFound:
        pass
    attributes = cert.subject.get_attributes_for_oid(NameOID.EMAIL_ADDRESS)
    return attributes[0].value if attributes else None


def cert_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def key_pem(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def write_credentials(directory, issued: Issued, stem: str) -> None:
    """Write <stem>.crt.pem and <stem>.key.pem (demo convenience)."""
    from pathlib import Path

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{stem}.crt.pem").write_bytes(cert_pem(issued.cert))
    (directory / f"{stem}.key.pem").write_bytes(key_pem(issued.key))
