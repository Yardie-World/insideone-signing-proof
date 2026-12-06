# signing-workflow

A small, runnable reference implementation of a **multi-party document signing
workflow backed by a two-tier X.509 PKI**.

It is the artifact for the insideOne skills proof. It is deliberately
dependency-light: Python 3.11+ and [`cryptography`](https://cryptography.io)
only, so a reviewer can read and run it in a few minutes.

## Run it

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

python -m signing_workflow demo     # end-to-end demo, writes ./artifacts
python -m unittest discover -s tests -v
```

Expected: the demo ends with six `PASS` lines, and all 17 tests pass.

## What the demo does

1. Creates a root CA, an issuing CA, and two signer certificates
   (`digitalSignature` + `nonRepudiation`, EKU `id-kp-documentSigning`).
2. Creates a synthetic PDF and sends it to two signers, in order.
3. Signs as Alice, retries the same request id (idempotent), then signs as Bob.
4. Verifies both signatures: document hash, RSA-PSS signature, certificate
   chain, validity window, key usage, EKU, CRL signature and revocation status.
5. Changes one byte of the document and shows verification failing.
6. Revokes Bob's certificate and shows verification failing.
7. Verifies the hash-chained audit log, then edits an event and shows the
   tamper being detected.
8. Writes the document, signatures, certificates, CRL and audit log to
   `artifacts/`.

## Layout

| Path | Purpose |
| --- | --- |
| `signing_workflow/ca.py` | Root/intermediate/signer certificate issuance, certificate profiles |
| `signing_workflow/pki.py` | PKI bootstrap, revocation registry, CRL generation |
| `signing_workflow/signing.py` | Canonical manifest + detached RSA-PSS signature |
| `signing_workflow/verify.py` | Offline verification with named checks |
| `signing_workflow/workflow.py` | Ordered envelope state machine, idempotency, identity binding |
| `signing_workflow/audit.py` | Append-only, hash-chained audit log |
| `signing_workflow/samplepdf.py` | Minimal PDF writer for the demo document |
| `tests/` | 17 tests covering the happy path and each failure mode |
| `OUTPUT.txt` | Captured output of the demo on a clean run |

## Scope: what is real and what is not

Real and tested: certificate issuance and profiles, ordered multi-party signing,
document-integrity binding, signature verification, chain and validity checks,
CRL generation and revocation checks, idempotent retries, audit tamper detection.

Not production yet, on purpose: the private keys are generated locally in
plain files (production: HSM/KMS, root offline), the signature container is a
JSON manifest rather than CAdES/PAdES, there is no timestamp authority, and
state lives in memory rather than a database. `docs/pki-design.md` in the
submission pack explains each gap and the migration path.

All data is synthetic. No client or personal data is included.
