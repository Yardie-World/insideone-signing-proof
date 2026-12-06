"""Offline verification of a detached signature artifact."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from .ca import DOCUMENT_SIGNING_OID, Issued, utcnow
from .signing import (
    MANIFEST_VERSION,
    SALT_LENGTH,
    Signature,
    canonical_json,
    cert_fingerprint,
    sha256_hex,
)


@dataclass(frozen=True)
class Check:
    code: str
    ok: bool
    detail: str = ""


@dataclass(frozen=True)
class Result:
    checks: tuple[Check, ...]

    @property
    def ok(self) -> bool:
        return all(check.ok for check in self.checks)

    @property
    def failed(self) -> tuple[Check, ...]:
        return tuple(check for check in self.checks if not check.ok)

    def summary(self) -> str:
        lines = []
        for check in self.checks:
            mark = "PASS" if check.ok else "FAIL"
            suffix = f" - {check.detail}" if check.detail else ""
            lines.append(f"[{mark}] {check.code}{suffix}")
        verdict = "VALID" if self.ok else "INVALID"
        return "\n".join([f"RESULT: {verdict}", *lines])


def _utc(value: dt.datetime) -> dt.datetime:
    return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)


def _not_before(cert: x509.Certificate) -> dt.datetime:
    value = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
    return _utc(value)


def _not_after(cert: x509.Certificate) -> dt.datetime:
    value = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    return _utc(value)


def _has_document_signing_eku(cert: x509.Certificate) -> bool:
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return False
    return DOCUMENT_SIGNING_OID in eku


def verify(
    document: bytes,
    signature: Signature,
    *,
    root: Issued,
    intermediate: Issued,
    signer_cert: x509.Certificate,
    crl: x509.CertificateRevocationList | None = None,
    at_time: dt.datetime | None = None,
    expected_workflow_id: str | None = None,
) -> Result:
    now = at_time or utcnow()
    manifest = signature.manifest
    checks: list[Check] = []

    checks.append(
        Check(
            "MANIFEST_VERSION",
            manifest.get("version") == MANIFEST_VERSION,
            f"version={manifest.get('version')!r}",
        )
    )

    if expected_workflow_id is not None:
        recorded_workflow = manifest.get("workflow_id")
        checks.append(
            Check(
                "WORKFLOW_BINDING",
                recorded_workflow == expected_workflow_id,
                f"workflow_id={recorded_workflow!r}"
                if recorded_workflow == expected_workflow_id
                else f"expected {expected_workflow_id!r}, got {recorded_workflow!r}",
            )
        )

    recorded_hash = manifest.get("document", {}).get("sha256")
    actual_hash = sha256_hex(document)
    checks.append(
        Check(
            "DOCUMENT_INTEGRITY",
            recorded_hash == actual_hash,
            "document bytes match the signed hash"
            if recorded_hash == actual_hash
            else f"expected {recorded_hash}, got {actual_hash}",
        )
    )
    checks.append(
        Check(
            "DOCUMENT_SIZE",
            manifest.get("document", {}).get("size") == len(document),
            f"{len(document)} bytes",
        )
    )

    bound_fingerprint = manifest.get("signer", {}).get("cert_sha256")
    actual_fingerprint = cert_fingerprint(signer_cert)
    checks.append(
        Check(
            "SIGNER_BINDING",
            bound_fingerprint == actual_fingerprint,
            "manifest is bound to the supplied certificate"
            if bound_fingerprint == actual_fingerprint
            else "certificate does not match the manifest",
        )
    )

    try:
        signer_cert.public_key().verify(
            signature.signature,
            canonical_json(manifest),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=SALT_LENGTH),
            hashes.SHA256(),
        )
        checks.append(
            Check("SIGNATURE", True, "RSA-PSS/SHA-256 over canonical manifest")
        )
    except (InvalidSignature, ValueError) as exc:
        checks.append(Check("SIGNATURE", False, type(exc).__name__))

    chain_ok = True
    chain_detail = f"{signer_cert.subject.rfc4514_string()} -> {intermediate.cert.subject.rfc4514_string()} -> {root.cert.subject.rfc4514_string()}"
    try:
        signer_cert.verify_directly_issued_by(intermediate.cert)
        intermediate.cert.verify_directly_issued_by(root.cert)
    except (ValueError, TypeError) as exc:
        chain_ok = False
        chain_detail = str(exc)
    checks.append(Check("CHAIN", chain_ok, chain_detail))

    for label, cert in (
        ("leaf", signer_cert),
        ("intermediate", intermediate.cert),
        ("root", root.cert),
    ):
        valid = _not_before(cert) <= now <= _not_after(cert)
        checks.append(
            Check(
                f"CERT_VALIDITY_{label.upper()}",
                valid,
                f"{_not_before(cert).date()} to {_not_after(cert).date()}",
            )
        )

    try:
        usage = signer_cert.extensions.get_extension_for_class(x509.KeyUsage).value
        usage_ok = usage.digital_signature and usage.content_commitment
        usage_detail = "digitalSignature + nonRepudiation"
    except x509.ExtensionNotFound:
        usage_ok, usage_detail = False, "key usage extension missing"
    checks.append(Check("KEY_USAGE", usage_ok, usage_detail))

    checks.append(
        Check(
            "EXTENDED_KEY_USAGE",
            _has_document_signing_eku(signer_cert),
            "id-kp-documentSigning present"
            if _has_document_signing_eku(signer_cert)
            else "id-kp-documentSigning missing",
        )
    )

    if crl is not None:
        try:
            crl_signature_ok = crl.is_signature_valid(intermediate.public_key)
        except Exception as exc:  # pragma: no cover - defensive
            crl_signature_ok = False
            crl_detail = type(exc).__name__
        else:
            crl_detail = "signed by the issuing CA"
        checks.append(
            Check(
                "CRL_SIGNATURE",
                crl_signature_ok and crl.issuer == intermediate.cert.subject,
                crl_detail,
            )
        )

        revoked = next(
            (
                entry
                for entry in crl
                if entry.serial_number == signer_cert.serial_number
            ),
            None,
        )
        revoked_at = None
        if revoked is not None:
            revoked_at = (
                getattr(revoked, "revocation_date_utc", None) or revoked.revocation_date
            )
        checks.append(
            Check(
                "REVOCATION",
                revoked is None,
                "signer certificate is not revoked"
                if revoked is None
                else f"revoked at {_utc(revoked_at).isoformat()}",
            )
        )

        next_update = getattr(crl, "next_update_utc", None) or crl.next_update
        fresh = _utc(next_update) >= now
        checks.append(
            Check(
                "CRL_FRESHNESS",
                fresh,
                f"next update {_utc(next_update).isoformat()}",
            )
        )

    return Result(tuple(checks))
