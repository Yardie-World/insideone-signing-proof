"""Detached, canonical-manifest signatures over arbitrary document bytes.

The wire format is intentionally boring: a JSON manifest plus a raw RSA-PSS
signature over the canonical manifest. That keeps the proof verifiable with
`cryptography` alone. Production formats (CAdES/PAdES) and the reason for
choosing them are discussed in docs/pki-design.md.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import secrets
import uuid
from dataclasses import dataclass
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .ca import utcnow

MANIFEST_VERSION = "1"
SALT_LENGTH = 32


def canonical_json(payload: Any) -> bytes:
    """Deterministic bytes: sorted keys, no whitespace, UTF-8."""
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rfc3339(value: dt.datetime) -> str:
    return (
        value.astimezone(dt.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def cert_fingerprint(cert: x509.Certificate) -> str:
    der = cert.public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).hexdigest()


@dataclass(frozen=True)
class Signature:
    manifest: dict
    signature: bytes

    def to_json(self) -> str:
        return json.dumps(
            {
                "manifest": self.manifest,
                "signature_b64": base64.b64encode(self.signature).decode("ascii"),
            },
            indent=2,
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, text: str) -> "Signature":
        payload = json.loads(text)
        return cls(
            manifest=payload["manifest"],
            signature=base64.b64decode(payload["signature_b64"]),
        )


def build_manifest(
    document: bytes,
    *,
    document_name: str,
    workflow_id: str,
    signer_id: str,
    cert: x509.Certificate,
    signed_at,
) -> dict:
    return {
        "version": MANIFEST_VERSION,
        "workflow_id": workflow_id,
        "document": {
            "name": document_name,
            "sha256": sha256_hex(document),
            "size": len(document),
        },
        "signer": {
            "id": signer_id,
            "subject": cert.subject.rfc4514_string(),
            "serial": format(cert.serial_number, "x"),
            "issuer": cert.issuer.rfc4514_string(),
            "cert_sha256": cert_fingerprint(cert),
        },
        "signed_at": rfc3339(signed_at),
        "nonce": secrets.token_hex(8),
    }


def sign_document(
    document: bytes,
    *,
    document_name: str,
    workflow_id: str,
    signer_id: str,
    cert: x509.Certificate,
    key: rsa.RSAPrivateKey,
    signed_at=None,
) -> Signature:
    manifest = build_manifest(
        document,
        document_name=document_name,
        workflow_id=workflow_id,
        signer_id=signer_id,
        cert=cert,
        signed_at=signed_at or utcnow(),
    )
    signature = key.sign(
        canonical_json(manifest),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=SALT_LENGTH),
        hashes.SHA256(),
    )
    return Signature(manifest=manifest, signature=signature)


def new_workflow_id(prefix: str = "env") -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"
