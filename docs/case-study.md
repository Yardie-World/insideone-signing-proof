# Case study: ordered multi-party signing on a two-tier PKI

**Author:** John Macharia Mwangi
**Artifact:** `signing-workflow/` (`https://github.com/Yardie-World/insideone-signing-proof`)
**Skill:** Document Signing Workflows · secondary: PKI Infrastructure

## 1. The problem I chose

Most "e-signature" features look finished long before they are correct: upload a
PDF, capture an image, mark it signed. The part that actually carries legal and
operational weight is the chain of custody — proving **who signed which bytes,
in what order, under which policy, and whether that is still true** after a
certificate expires or is revoked.

That framing gives a testable problem rather than a concept:

1. The document must be fixed before the first signature, so a later swap is
   detectable.
2. Each signature must be bound to a real identity, not a typed name.
3. Order must be enforced when the business process requires it (countersign
   after approval, not before).
4. Retries must not create duplicate signatures.
5. Verification must survive the happy path being wrong: tampered bytes,
   revoked keys, expired certificates, missing revocation data.
6. The audit trail must be tamper-evident, because the audit trail is often the
   only evidence left.

## 2. What I built

A Python 3.11+ package (only runtime dependency: `cryptography`) that implements
all six, with a CLI demo, a synthetic PDF, and 17 tests.

| Layer | Implementation |
| --- | --- |
| PKI | Root CA → issuing CA → signer certificates, correct extensions, CRL distribution point |
| Signature | Detached RSA-PSS/SHA-256 over a canonical JSON manifest |
| Workflow | Ordered participants, identity binding, idempotency, decline, state machine |
| Verification | 15 named checks, offline, returns reasons not a boolean |
| Audit | Append-only log, each event commits to the previous event's SHA-256 |
| Demo | Two signers, then tamper, revocation and audit-forgery tests |

## 3. Architecture

```mermaid
flowchart LR
  C[API / CLI] --> E[Envelope state machine]
  E -->|bind SHA-256 before send| D[(Document bytes)]
  E -->|issue signer cert| I[Issuing CA]
  I --> R[Root CA<br/>offline in production]
  E --> S[Signature service]
  S --> M[Canonical manifest]
  S --> K[RSA-PSS sign]
  E --> A[(Hash-chained audit log)]
  V[Verifier] -->|document + artifact| S
  V -->|CRL| I
```

### Signing sequence

```mermaid
sequenceDiagram
  participant Sender
  participant Env as Envelope
  participant Alice
  participant Bob
  participant Verifier
  Sender->>Env: create(document), add participants in order
  Env->>Env: hash document, state = sent
  Alice->>Env: sign(cert, key, request_id)
  Env->>Env: order ok? identity ok? hash unchanged?
  Env-->>Verifier: signature A (manifest + RSA-PSS)
  Bob->>Env: sign(cert, key, request_id)
  Env-->>Verifier: signature B
  Verifier->>Verifier: hash, signature, chain, validity, KU/EKU, CRL, audit
```

The manifest is the unit of evidence:

```json
{
  "version": "1",
  "workflow_id": "env_…",
  "document": { "name": "mutual-nda.pdf", "sha256": "31a7…", "size": 1268 },
  "signer": { "id": "alice@example.com", "serial": "72da…", "cert_sha256": "…" },
  "signed_at": "2026-12-06T17:23:35Z",
  "nonce": "…"
}
```

Verification rebuilds the canonical bytes (sorted keys, no whitespace) and
checks the signature over them. Nothing in the verification path needs the
original signing service, which is the point: evidence must outlive the system
that produced it.

## 4. Decisions and trade-offs

| Decision | Chosen | Alternative | Why | What it costs |
| --- | --- | --- | --- | --- |
| Signature container | Canonical JSON manifest + detached signature | CAdES/PAdES | Readable, testable in ~40 lines, no PDF parser | No Adobe/ETSI interop; production swaps to PAdES and keeps the manifest as the evidence envelope |
| Padding | RSA-PSS/SHA-256 | PKCS#1 v1.5 | Modern, provably secure padding | Slightly larger signatures; some legacy verifiers prefer v1.5 |
| Revocation | Signed CRL, checked at verification | OCSP | Offline verifiable, no per-check network dependency or privacy leak | Staleness window; production adds OCSP + short-lived certs |
| Order enforcement | Server-side next-signer rule | Per-signer one-time links only | Rule survives link forwarding; link is defence in depth | Still need rate limiting and token expiry in production |
| Retry semantics | Idempotency key per participant | "Last write wins" | Network retries are normal; duplicates are not | Requires a durable key store in production |
| Identity binding | Certificate SAN email = participant email | Trust the caller's user id | Removes an entire class of "signed as someone else" bugs | Depends on issuance doing real identity proofing |
| Audit integrity | Hash chain | External WORM store | Portable, verifiable offline, cheap | Chain alone cannot prevent truncation of the tail; production anchors the head externally |
| State | In-memory | Postgres + outbox | Demo simplicity | No durability; stated as a limit, not hidden |

The interesting trade-off is the first one. PAdES is the correct production
format, but implementing it badly (no DSS, no LTV, wrong byte ranges) is worse
than a small correct container that a reviewer can audit line by line. The
design note describes the migration: `pyHanko` for PAdES B-B/B-LT, an RFC 3161
timestamp authority, and a DSS for long-term validation.

## 5. Failure modes, and the tests that pin them

| Failure | Expected behaviour | Test |
| --- | --- | --- |
| One byte of the document changes | `DOCUMENT_INTEGRITY` fails, overall invalid | `test_tampered_document_fails` |
| A signature is lifted into another envelope | `WORKFLOW_BINDING` fails | `test_signature_is_bound_to_its_envelope` |
| Signer key is revoked | `REVOCATION` fails with revocation date | `test_revoked_certificate_fails` |
| Certificate has expired | `CERT_VALIDITY_LEAF` fails | `test_expired_certificate_fails` |
| Bob signs before Alice | `WorkflowError: out of order` | `test_out_of_order_signing_is_rejected` |
| Alice's link is used with Bob's certificate | Identity mismatch rejected | `test_certificate_identity_must_match_participant` |
| Client retries a signed request | Same signature returned, no duplicate | `test_retry_is_idempotent` |
| Document edited after send | Signing refused | `test_document_change_after_send_is_rejected` |
| Envelope is declined | Further signing refused | `test_declined_envelope_cannot_be_signed` |
| Someone edits the audit log | Chain verification names the event | `test_audit_log_detects_tampering` |
| Someone deletes an audit event | Sequence check fails | `test_audit_log_detects_removed_event` |
| Artifact is presented with another cert | `SIGNER_BINDING` and `SIGNATURE` fail | `test_manifest_bound_to_a_different_certificate_fails` |

A verifier returns reasons, not `False`:

```
RESULT: INVALID
[PASS] DOCUMENT_INTEGRITY - document bytes match the signed hash
[FAIL] REVOCATION - revoked at 2026-12-06T17:23:35+00:00
[PASS] CRL_SIGNATURE - signed by the issuing CA
```

That shape matters in support: "invalid" is not actionable, "revoked at
17:23:35Z" is.

## 6. Results

Clean run (`signing-workflow/OUTPUT.txt`):

```
PASS  alice signature valid
PASS  bob signature valid
PASS  tampered document rejected
PASS  revoked signer rejected
PASS  audit chain intact
PASS  audit tamper detected

Ran 17 tests
OK
```

## 7. What I would build next

1. **PAdES B-LT** with `pyHanko`, RFC 3161 timestamps and a DSS, keeping the
   manifest as the internal evidence record.
2. **HSM/KMS key custody**: root offline, issuing key in a managed HSM, signing
   keys non-exportable; dual control for CA operations.
3. **Durable workflow**: Postgres state, transactional outbox, idempotency keys,
   signed single-use links with expiry.
4. **Identity proofing**: OIDC login plus a documented assurance level per
   signer, so the certificate is not the only identity signal.
5. **Operations**: structured audit export, metrics on signing latency and
   failure codes, alerting on CRL freshness and CA expiry.

## 8. Language coverage

The design is not Python-specific; I chose Python for the artifact because it is
the fastest language to make the protocol readable. The same boundaries map
directly:

| Concern | Python (built) | TypeScript | Go | Java / .NET |
| --- | --- | --- | --- | --- |
| X.509 + CMS | `cryptography` | `@peculiar/x509`, `pkijs` | `crypto/x509`, `go-pkcs7` | BouncyCastle / `System.Security.Cryptography` |
| Service API | CLI + module now | Fastify/NestJS | `net/http` | Spring / ASP.NET Core |
| Tests | `unittest` | Vitest | `testing` | JUnit / xUnit |

I am comfortable moving between these; the hard part is the state machine and
the failure semantics, and those are language-independent.
