# Document signing workflows on a two-tier PKI

Work sample by **John Macharia Mwangi** — a runnable reference implementation of
ordered, multi-party document signing with X.509 certificates.

A document is bound to an envelope before the first signature. Signers act in
order, each signature is bound to the signer's certificate, retries are
idempotent, and verification runs offline against the document, the certificate
chain and a CRL. Every state change lands in a hash-chained audit log.

## Run it

```bash
git clone https://github.com/Yardie-World/insideone-signing-proof
cd insideone-signing-proof/signing-workflow
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m signing_workflow demo
python -m unittest discover -s tests -v
```

The demo ends with six `PASS` rows and the suite has 17 tests.
`signing-workflow/OUTPUT.txt` is the captured clean run.

## What it demonstrates

| Claim | Where to look |
| --- | --- |
| Ordered, multi-party signing with explicit state transitions | `signing-workflow/signing_workflow/workflow.py` |
| X.509 issuance with correct profiles (`nonRepudiation`, `id-kp-documentSigning`) | `signing-workflow/signing_workflow/ca.py`, `docs/pki-design.md` |
| Offline verification with named checks, not a boolean | `signing-workflow/signing_workflow/verify.py` |
| Revocation: signed CRL, revocation status and freshness | `signing-workflow/signing_workflow/pki.py` |
| Tamper-evident audit trail | `signing-workflow/signing_workflow/audit.py` |
| Failure-path tests: tamper, revocation, expiry, order, replay, audit edits | `signing-workflow/tests/` |
| Design rationale and trade-offs | `docs/case-study.md` |
| Certificate profiles, key custody, timestamping, threat model | `docs/pki-design.md` |

## Layout

| Path | Purpose |
| --- | --- |
| `signing-workflow/` | Python package, CLI, tests and captured demo output |
| `docs/case-study.md` | Problem, architecture, decisions, failure modes, results |
| `docs/pki-design.md` | PKI design note: profiles, revocation, LTV, threats |
| `docs/job-mapping.md` | Requirement → evidence map for a software engineering role |

## Scope

The demo generates keys locally, uses a JSON manifest instead of PAdES, has no
timestamp authority, and keeps state in memory. Those limits are deliberate and
each has a migration path in `docs/pki-design.md`; a work sample should state
what it does not do.

All documents, names and certificates are synthetic. No client or personal data
is included. See `NOTICE`.
