"""PKI bootstrap and revocation handling."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .ca import (
    Issued,
    create_intermediate,
    create_root_ca,
    issue_signer,
    utcnow,
)


@dataclass
class RevocationList:
    """In-memory revocation registry that can emit a signed X.509 CRL."""

    revoked: dict[int, tuple[dt.datetime, x509.ReasonFlags]] = field(
        default_factory=dict
    )

    def revoke(
        self,
        cert: x509.Certificate,
        *,
        when: dt.datetime | None = None,
        reason: x509.ReasonFlags = x509.ReasonFlags.key_compromise,
    ) -> None:
        self.revoked[cert.serial_number] = (when or utcnow(), reason)

    def is_revoked(self, cert: x509.Certificate) -> bool:
        return cert.serial_number in self.revoked

    def build(self, issuer: Issued, *, next_update_days: int = 7):
        now = utcnow()
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(issuer.cert.subject)
            .last_update(now.replace(tzinfo=None))
            .next_update(
                (now + dt.timedelta(days=next_update_days)).replace(tzinfo=None)
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key),
                critical=False,
            )
        )

        for serial, (when, reason) in sorted(self.revoked.items()):
            entry = (
                x509.RevokedCertificateBuilder()
                .serial_number(serial)
                .revocation_date(when.replace(tzinfo=None))
                .add_extension(x509.CRLReason(reason), critical=False)
                .build()
            )
            builder = builder.add_revoked_certificate(entry)

        return builder.sign(issuer.key, hashes.SHA256())


@dataclass
class PKI:
    """Two-tier CA: offline-style root, online issuing CA, plus a CRL."""

    root: Issued
    intermediate: Issued
    crl_url: str = "https://pki.example.invalid/issuing-ca.crl"
    revocations: RevocationList = field(default_factory=RevocationList)

    @classmethod
    def bootstrap(cls, *, key_size: int = 2048) -> "PKI":
        root = create_root_ca(key_size=key_size)
        intermediate = create_intermediate(root, key_size=key_size)
        return cls(root=root, intermediate=intermediate)

    def issue(self, common_name: str, email: str, **kwargs) -> Issued:
        kwargs.setdefault("crl_url", self.crl_url)
        return issue_signer(self.intermediate, common_name, email, **kwargs)

    def crl(self):
        return self.revocations.build(self.intermediate)
