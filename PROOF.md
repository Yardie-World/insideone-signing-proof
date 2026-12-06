# PROOF.md — paste-ready submission text

## Field values

- **Skill:** `Document Signing Workflows`
- **Proof type:** Work sample (runnable repository + design note)
- **Title:** Ordered multi-party document signing on a two-tier PKI
- **Link:** `https://github.com/Yardie-World/insideone-signing-proof`

## Short description (≤ 70 words)

A runnable Python service that sends a document to multiple signers in order,
binds every signature to a real X.509 certificate, and verifies the result
offline: document hash, RSA-PSS signature, chain, validity, key usage, CRL
revocation and a hash-chained audit trail. Seventeen tests cover the happy path
and each deliberate failure: tamper, revocation, expiry, out-of-order signing,
replay and audit edits.

## Standard description (≤ 200 words)

I built a small but complete document signing workflow to show the parts that
usually break in production. A two-tier PKI (offline-style root, issuing CA)
issues signer certificates with `digitalSignature`, `nonRepudiation` and the
`id-kp-documentSigning` EKU. A document is bound to the envelope before the
first signature; signing is sequential, identity is checked against the
certificate's SAN, and retries with the same request id are idempotent. Each
signature is a detached RSA-PSS signature over a canonical JSON manifest that
records the document hash, signer, certificate fingerprint and timestamp.

Verification is offline and returns named checks rather than a boolean:
manifest version, workflow binding, document integrity, signer binding,
signature, chain, three validity windows, key usage, EKU, CRL signature,
revocation and CRL freshness.
The demo then tampers with one byte, revokes a signer, and edits the audit log
to show each failure being caught. The audit log is append-only and
hash-chained, so removal or reordering is detectable.

Deliberate limits, with migration paths in the design note: local demo keys
instead of an HSM, a JSON manifest instead of PAdES, no RFC 3161 timestamp, and
in-memory state instead of a database.

## Verification (for the reviewer)

```bash
git clone https://github.com/Yardie-World/insideone-signing-proof proof
cd proof/signing-workflow
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m signing_workflow demo          # ends with six PASS rows
python -m unittest discover -s tests -v  # 17 tests
```

Then read `docs/pki-design.md` for the certificate profiles, revocation and
long-term-validation design, and `docs/case-study.md` for the trade-offs.

## Why this is the right evidence for this skill

Document signing is not "draw a signature on a PDF". The skill is the chain of
custody: proving who signed which bytes, in which order, under which policy,
and whether that is still true after a key is revoked. This artifact tests that
chain at every link, and shows the negative cases — which is where signing
implementations actually fail.
