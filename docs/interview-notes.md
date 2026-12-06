# Interview notes

Short answers, tied back to the artifact. Rehearse the first three; the rest are
for follow-ups.

## 1. Walk me through what happens when a document is signed

The sender creates an envelope, the server hashes the document and stores that
hash before any signature exists. Each participant gets an ordered slot and a
single-use intent. When a signer acts, the server checks four things in order:
the envelope is in a signable state, it is this participant's turn, the
certificate identity matches the participant, and the document still hashes to
the value captured at send time. It then builds a canonical manifest — workflow
id, document hash, signer, certificate fingerprint, timestamp, nonce — and signs
those bytes with RSA-PSS. The signature is appended, the audit chain grows, and
the envelope either waits or completes. Verification never calls the signing
service: it gets the document, the artifact, the chain and a CRL.

## 2. Why two tiers, and what does path length do?

The root key signs only the issuing CA, so it can stay offline. If the online
issuing key is compromised, you revoke and replace the issuing CA without
re-rooting every trust anchor you have shipped. `path_length` limits how many
CA certificates may follow in a valid chain: 1 under the root means one
intermediate, 0 on the issuing CA means no further CA certificates. Without it,
a compromised intermediate could mint another CA.

## 3. Key usage vs extended key usage — why both?

Key usage is the coarse capability: can this key sign, encipher, sign
certificates, sign CRLs. Extended key usage narrows the purpose:
`id-kp-documentSigning` for documents, `serverAuth` for TLS, `emailProtection`
for S/MIME. A certificate that can sign anything is a liability. Both are
checked, and the document-signing EKU is required, not optional. For
non-repudiation the `contentCommitment` bit matters; without it a verifier may
treat the signature as authentication only.

## 4. Why RSA-PSS rather than PKCS#1 v1.5?

PSS has a security proof and avoids the padding pitfalls that made v1.5 fragile
in other contexts. It is widely supported now. I would choose ECDSA P-256/P-384
when signature size or signing throughput matters and the verifier ecosystem
supports it. RSA-2048 in the demo is a speed choice, not a recommendation —
production is RSA-3072/4096 or EC.

## 5. How do you know the document wasn't changed after signing?

The manifest contains the SHA-256 of the exact bytes and the byte length. The
signature covers the canonical manifest. Change one byte and either the hash or
the size check fails before the signature is even considered. The demo does this
on camera: the cryptographic signature still verifies, but
`DOCUMENT_INTEGRITY` fails. That distinction matters — a verifier that only
checks the signature would call the tampered file valid.

## 6. Revocation, and what if the CRL is unavailable?

The demo builds a signed CRL with `lastUpdate`, `nextUpdate` and reason codes;
verification checks the CRL signature, issuer, serial membership and freshness.
If the CRL is unavailable, the answer is policy: for a qualified signature,
"unknown" must not become "valid". Production uses OCSP as well, short-lived
certificates to shrink the window, and an explicit soft-fail rule per assurance
level. The audit log records which revocation data was used at verification
time, so the decision is reviewable later.

## 7. Why not OCSP only?

OCSP is fresher but adds a per-verification network dependency and leaks who is
checking which certificate. CRLs are cacheable and offline-verifiable but stale
within `nextUpdate`. Using both gives a fast path and a fallback; neither alone
is a complete answer. The larger lever is short-lived certificates.

## 8. What is missing to call this a QES?

A lot, and I would not claim it. QES requires a qualified certificate from a
supervised QTSP, identity proofing at the required assurance level, a qualified
signature creation device, and — where statutory form requires it — a qualified
timestamp. The artifact has the mechanics (identity binding, integrity,
non-repudiation, revocation) but not the regulatory trust chain. Conflating the
two is a compliance incident.

## 9. Timestamping and long-term validation

A signature proves the bytes and the key at signing time, not when signing
happened, and it stops being verifiable when the certificate expires or the CA
disappears. An RFC 3161 timestamp from a trusted TSA fixes the "when". PAdES
B-LT embeds the validation material in the PDF's DSS so a future verifier does
not need the original endpoints. B-LTA adds periodic archive timestamps to
survive algorithm deprecation. My verifier already accepts an `at_time` and a
CRL snapshot — that is the seam where LTV plugs in.

## 10. Replay and duplicate signing

Every manifest binds the workflow id, a nonce and the document hash, so a
signature cannot be lifted into another envelope. Duplicate submits are handled
with an idempotency key per participant: the retry returns the existing
signature instead of creating a second one. A single-use, expiring signing link
adds defence in depth. In production the idempotency key needs durable storage
and a uniqueness constraint, not a dictionary.

## 11. How would you scale the state machine?

Move state to Postgres with a row per envelope and a transition table; use
`SELECT ... FOR UPDATE` or optimistic versioning on the envelope row. Write the
audit event in the same transaction as the state change, or use an outbox so the
event cannot be lost. Signing is CPU-bound but short; the real risks are
duplicate requests, abandoned envelopes and clock skew, so add expiry, a
reconciler, and metrics by failure code. The in-memory demo is a deliberate
simplification, documented as such.

## 12. A key is compromised on Friday night. What do you do?

Revoke the certificate, publish a fresh CRL immediately, and invalidate
signatures made after the compromise window — but not silently: the verification
result must say "revoked at", and existing completed envelopes need review.
Rotate the issuing key if it is the CA, re-issue signer certificates, notify
customers with the affected serials and time window, and preserve the audit log
and old revocation data for the investigation. Then fix the root cause: HSM
policy, access review, alerting on anomalous signing volume.

## Questions worth asking them

- Which signature formats and assurance levels are in scope (SES/AES/QES), and
  for which markets (eIDAS, ZertES, US)?
- Is there an existing QTSP/TSA relationship, or is that being built?
- Where do signing keys live today, and who can use them?
- What is the split between platform, integration and customer-specific work?
- How is verification supported years later — DSS, archival, or re-fetch?
