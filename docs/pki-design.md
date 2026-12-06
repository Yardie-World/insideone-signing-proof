# PKI design note

Companion to `signing-workflow/`. This is the part that separates "sign a PDF"
from "operate a signing service": profiles, custody, revocation, time, and what
happens years later when someone disputes a signature.

## 1. Trust hierarchy

```
Root CA (offline, 10 years)
  └── Issuing CA (online, 5 years, path length 0)
        ├── Signer certificate (1 year, id-kp-documentSigning)
        └── CRL (7-day nextUpdate)
```

Two tiers, not one. The root key signs only the issuing CA certificate, so a
compromise of the online issuing key does not require re-rooting every trust
anchor — the issuing CA is revoked and replaced. The root is kept offline with
dual control; the issuing key lives in an HSM and is used through a narrow
signing API that cannot issue a CA certificate.

A single-tier CA is simpler and tempting for a demo. It is also the design that
makes incident response a company-wide trust reset.

## 2. Certificate profiles

These are the exact values in `ca.py`.

| Field | Root CA | Issuing CA | Signer |
| --- | --- | --- | --- |
| `basicConstraints` | CA, pathlen 1, critical | CA, pathlen 0, critical | CA=false, critical |
| `keyUsage` | keyCertSign, cRLSign | keyCertSign, cRLSign | digitalSignature, **contentCommitment** (nonRepudiation) |
| `extendedKeyUsage` | — | — | `id-kp-documentSigning` (1.3.6.1.5.5.7.3.36), emailProtection |
| `subjectAltName` | — | — | `rfc822Name` = signer email |
| `subjectKeyIdentifier` | SHA-1 of public key | same | same |
| `authorityKeyIdentifier` | self | root key id | issuing key id |
| `cRLDistributionPoints` | — | — | URI of the issuing CA CRL |
| Validity | 10 years | 5 years | 1 year |
| Key | RSA-2048 (demo) | RSA-2048 (demo) | RSA-2048 (demo) |

Notes that matter:

- `contentCommitment` is the non-repudiation bit. Without it, a verifier is
  entitled to treat the signature as authentication, not as a commitment.
- `id-kp-documentSigning` is the ETSI purpose OID for document signing. A
  generic TLS or email certificate should not be accepted for signing a
  contract, even if the cryptography verifies.
- Production key sizes: RSA-3072/4096 or ECDSA P-256/P-384. RSA-2048 is used
  here only so the demo and tests stay fast.
- Never reuse one key pair for TLS, email and document signing. Separate
  profiles, separate custody.

## 3. Key lifecycle

| Stage | Demo | Production |
| --- | --- | --- |
| Generation | in-process, `cryptography` | HSM/KMS, non-exportable |
| Storage | PEM files on disk | HSM; root in offline HSM + paper backup |
| Use | direct function call | signing API with authn, authz, rate limits, audit |
| Rotation | none | issuing CA every 2–5 years; signer keys per certificate lifetime |
| Destruction | delete files | documented ceremony, dual control, tamper-evident record |

The root private key never touches a networked host. Issuing happens in a
controlled session; every issuance is logged with operator identity, template,
subject and serial.

## 4. Identity binding

The certificate's SAN email must equal the participant's email
(`Envelope.sign`). That closes the "I have a valid certificate, so I can sign as
anyone" gap, but it only moves the trust question to issuance. Production needs:

- an explicit identity assurance level per signer (eIDAS `low`/`substantial`/`high`);
- an IdP or KYC step before issuance, not a self-asserted email;
- re-verification if the email/identity changes mid-envelope.

## 5. Revocation

The demo issues a signed CRL with `lastUpdate`, `nextUpdate` and per-entry
reason codes, and verification checks four things: CRL signature, issuer,
serial membership, and freshness.

CRL vs OCSP is not a religious choice:

| | CRL | OCSP |
| --- | --- | --- |
| Freshness | bounded by `nextUpdate` | near-real-time |
| Availability | single file, cacheable | per-request dependency |
| Privacy | no per-verifier leak | responder sees who is checking |
| Size | grows with revocations | constant |
| Failure mode | stale but usable | hard fail or soft-fail policy decision |

Production answer: **both**, plus short-lived certificates. A 24-hour signer
certificate makes revocation a corner case rather than the primary control.
Soft-fail must be an explicit policy: for a qualified signature, "cannot
determine revocation status" should not silently become "valid".

The hash-chained audit log is not a substitute for revocation, and revocation is
not a substitute for the audit log. One answers "is this credential still
trusted", the other answers "what happened".

## 6. Time and long-term validation

A signature that is valid today can become unverifiable when the signer's
certificate expires, the CA is replaced, or the algorithms age. That is a
time problem, not a crypto problem, and it needs a time answer:

1. **RFC 3161 timestamp** from a trusted TSA over the signature value. This
   proves the signature existed at a point in time, before expiry/revocation.
2. **PAdES B-LT**: embed validation material (certificates, CRLs/OCSP
   responses, timestamps) in the document's DSS so a verifier does not need the
   original CA endpoints.
3. **PAdES B-LTA**: periodic archive timestamps to survive algorithm deprecation
   over decades.
4. **Evidence export**: store the document, all signatures, the full chain, the
   CRL/OCSP snapshots used, and the verification report together. A verifier
   that has to reconstruct context from live endpoints is one outage away from
   "unknown".

The demo stops before this layer; the verifier already takes an `at_time` and a
CRL, which is the seam where timestamps and archived revocation data plug in.

## 7. Formats

| Format | Container | Best for | Cost |
| --- | --- | --- | --- |
| Detached manifest (this demo) | JSON + raw signature | internal evidence, tests, audit | no third-party interop |
| CAdES-BES/B-LT | CMS/PKCS#7 | API payloads, non-PDF documents | ASN.1 complexity |
| PAdES-B-B/B-LT | PDF incremental update + DSS | contracts, invoices, anything a human opens | PDF byte-range handling |
| XAdES | XMLDSig | XML/regulated e-invoicing | XML canonicalisation pitfalls |
| ASiC | ZIP of CAdES/XAdES | container + attachments | ecosystem support |

For a product where a counterparty opens the file in Adobe or a government
portal, PAdES is the answer. `pyHanko` plus a DSS is the pragmatic stack; the
manifest in this repo would remain the internal audit record.

## 8. Regulation (what changes the requirements)

| Regime | Relevance |
| --- | --- |
| eIDAS (EU) 910/2014 | SES/AES/QES levels; QES has the effect of a handwritten signature; QTSP supervision and trusted lists |
| ZertES (Switzerland) | Swiss equivalent; QES requires a recognised CSP and qualified timestamp for statutory form |
| ESIGN / UETA (US) | Technology-neutral; intent, consent and record retention are the operative requirements |
| eIDAS 2.0 / EUDI Wallet | Relying-party registration, wallet-based signing, new trust-service categories |

The engineering consequence: "signed" is not one assurance level. The product
must record which level was used and display it honestly. A QES badge on an SES
signature is a compliance incident, not a UI detail.

## 9. Threat model

| Threat | Impact | Demo mitigation | Production addition |
| --- | --- | --- | --- |
| Document swapped after send | Wrong bytes signed | Hash bound before send; signing refuses on change | Immutable document store, version ids |
| Signature replay to another envelope | Signature reused | `workflow_id`, nonce and doc hash in manifest | Short-lived signing tokens, server-side nonce store |
| Signing out of order | Contract executed before approval | Next-signer rule | One-time links + server-side policy |
| Duplicate submit | Two signatures, inconsistent state | Idempotency key | Durable idempotency table |
| Certificate misuse | Signing as another person | SAN email binding | Real identity proofing, assurance levels |
| Key compromise | Forged signatures | CRL check | HSM, short-lived certs, OCSP, monitoring |
| Stale CRL | Revoked key accepted | `CRL_FRESHNESS` check | OCSP + soft-fail policy, alerting |
| Audit log edit | Repudiation | Hash chain + sequence | External anchoring (WORM, transparency log) |
| Tail truncation | Missing last events | Not solved by a chain alone | Periodic signed checkpoints to external store |
| Rogue CA | Whole trust domain | Path length + name constraints (prod) | Offline root, ceremony, name constraints, audits |

## 10. Production checklist

- [ ] Root offline, dual control, documented ceremony, HSM-backed
- [ ] Issuing key in HSM; issuance API authenticated and audited
- [ ] Name constraints on the issuing CA; no wildcard subjects
- [ ] Signer certificate lifetime ≤ 1 year; short-lived where possible
- [ ] CRL + OCSP, freshness alerts, explicit soft-fail policy
- [ ] RFC 3161 timestamps; PAdES B-LT for archived documents
- [ ] DSS embedded; verification does not depend on live CA endpoints
- [ ] Key rotation and re-issuance runbooks, tested
- [ ] Immutable document store; hash recorded before first signature
- [ ] Audit log anchored externally; retention aligned to contract law
- [ ] Verification API returns named reasons, not a boolean
- [ ] Assurance level stored and displayed per signature
