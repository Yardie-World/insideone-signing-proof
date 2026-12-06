# Requirement → evidence map

This map connects the work sample to the responsibilities of a software
engineering role: strong Python, API and backend design, security engineering,
testing, documentation and product judgement. Each row points at the code or
document where the claim can be checked.

| Requirement | Evidence in this pack | Where to look |
| --- | --- | --- |
| Strong Python | Typed package, dataclasses, enums, `pathlib`, packaging, CLI, 17 tests, no framework hiding the logic | `signing-workflow/signing_workflow/` |
| Other languages | Same design mapped to TypeScript, Go, Java and .NET with the relevant libraries | `case-study.md` §8 |
| API / backend design | Envelope state machine with explicit transitions, idempotency and error taxonomy | `workflow.py` |
| Security engineering | X.509 profiles, non-repudiation bit, EKU, chain validation, CRL freshness | `ca.py`, `verify.py`, `pki-design.md` |
| Cryptography judgement | PSS over PKCS#1 v1.5, RSA vs ECDSA, why a JSON container here and PAdES in production | `case-study.md` §4 |
| Testing | Every failure mode has a named test; includes negative and adversarial cases | `tests/test_signing_workflow.py` |
| Debuggability | Verification returns named checks with detail, not a boolean | `verify.py`, demo output |
| Documentation | One-page proof, case study, design note, runbook-style checklist | this pack |
| Product thinking | Scope cut explicitly: what is real, what is deferred, and why | `README.md`, `case-study.md` §7 |
| Incident mindset | Threat model with demo mitigation vs production control | `pki-design.md` §9 |
| Communication | Short and long versions of the same claim, written for a reviewer with limited time | `README.md`, `case-study.md` |

## Python specifics a reviewer can check quickly

- **Types:** `from __future__ import annotations`, `X | None`, typed returns,
  frozen dataclasses for value objects.
- **State modelling:** `State(str, Enum)` plus a guard at every transition, not
  scattered `if status == ...` checks.
- **Errors:** a single `WorkflowError` for policy violations; verification never
  raises for a bad signature, it returns failed checks. Callers can distinguish
  "invalid evidence" from "bug".
- **Determinism:** canonical JSON (sorted keys, no whitespace) makes signatures
  reproducible; a subtle source of production bugs is avoided by construction.
- **Packaging:** `pyproject.toml`, console entry point, no hidden global state.
- **Tests:** `unittest` only, so the suite runs with the standard library on any
  machine; no fixture framework to install.

## Talking points for the interview

1. **Why not just use a library?** Because the library signs bytes; the product
   problem is deciding *which* bytes, *whose* identity, *what order*, and *what
   happens on retry*. That logic is where incidents live.
2. **Why a JSON manifest instead of PAdES in the demo?** PAdES is the right
   production format, but a half-correct PAdES implementation (wrong byte
   ranges, no DSS) is worse than a small container a reviewer can verify. The
   migration path is explicit.
3. **What breaks first at scale?** State: in-memory envelopes, idempotency keys
   and audit logs all need durability and transactions; then key custody, then
   revocation freshness.
