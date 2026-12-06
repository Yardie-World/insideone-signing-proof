# Proof pack — Document Signing Workflows (with PKI)

Submission material for the insideOne skills proof.

**Primary skill:** `Document Signing Workflows`
**Same artifact supports:** `PKI Infrastructure`
**Role fit:** Software Engineer — Python, with the same design expressed in TypeScript, Go, Java and .NET.

> Use the primary label exactly as written on the skill page. "Signatures" was
> rejected because it is a concept, not a testable skill. Put PKI in the
> description, not in the skill field.

## Set before publishing

| Field | Value |
| --- | --- |
| Repository | `https://github.com/Yardie-World/insideone-signing-proof` — create this repo and push this folder |
| Name | John Macharia Mwangi |

The proof link must be the **repository**, not your profile. If the form also has
a portfolio/website field, put `https://github.com/Yardie-World` there.

Read `docs/make-it-yours.md` first: the process includes a live challenge, so
submit only what you can explain and change yourself.

## 60-second review path

```bash
git clone https://github.com/Yardie-World/insideone-signing-proof proof
cd proof/signing-workflow
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m signing_workflow demo
python -m unittest discover -s tests -v
```

You should see six `PASS` rows at the end of the demo and 17 passing tests.
`signing-workflow/OUTPUT.txt` is the captured clean run if you would rather read
than execute.

## Files

| File | Use |
| --- | --- |
| `PROOF.md` | Copy-paste text for the skill page ("Drop a proof") |
| `docs/make-it-yours.md` | How to own this before publishing (read this first) |
| `docs/case-study.md` | The main document: problem, design, trade-offs, failures, results |
| `docs/pki-design.md` | Certificate profiles, revocation, timestamping, threat model |
| `docs/job-mapping.md` | Requirement → evidence map for the software engineering role |
| `docs/submission-checklist.md` | Step-by-step submission, scoring strategy, do-nots |
| `docs/vouch-request.md` | Copy for asking a colleague to vouch |
| `docs/interview-notes.md` | Twelve likely follow-up questions with short answers |
| `signing-workflow/` | Runnable artifact, tests, captured output |

## What this proves, in one table

| Claim | Where a reviewer can check it |
| --- | --- |
| Designs a signing flow end to end | `docs/case-study.md`, `workflow.py` |
| Can implement X.509 correctly | `ca.py`, certificate profile table in `docs/pki-design.md` |
| Understands revocation, not just signing | `pki.py`, tamper/revocation checks in `verify.py` |
| Writes testable failure paths | 17 tests in `tests/`, most named after a failure mode |
| Python beyond scripts | Typing, dataclasses, state machine, packaging, CLI, tests |
| Security judgement | Trade-off and threat-model tables, explicit non-goals |
| Communicates with engineers and non-engineers | This pack: one-page proof, case study, design note |

## Stated limitations (on purpose)

The demo generates keys locally, uses a JSON manifest instead of PAdES, has no
timestamp authority, and keeps state in memory. These are not hidden; each has a
migration path in `docs/pki-design.md`. A submission that claims production
hardening it does not have is a red flag; a submission that names its own gaps
and the fix is an engineering signal.
