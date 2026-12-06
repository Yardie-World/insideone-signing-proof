"""End-to-end demo: PKI bootstrap, two-party signing, verification, failure tests."""

from __future__ import annotations

import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .ca import write_credentials
from .pki import PKI
from .samplepdf import simple_pdf
from .verify import Result, verify
from .workflow import Envelope


def _rule(label: str) -> None:
    print(f"\n--- {label} " + "-" * max(0, 62 - len(label)))


def _print_result(result: Result) -> None:
    print(result.summary())


def demo(output_dir: Path) -> int:
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    _rule("1. PKI")
    pki = PKI.bootstrap()
    alice = pki.issue("Alice Example", "alice@example.com")
    bob = pki.issue("Bob Example", "bob@example.com")
    for label, issued in (
        ("root", pki.root),
        ("issuing", pki.intermediate),
        ("alice", alice),
        ("bob", bob),
    ):
        print(f"{label:8s} {issued.cert.subject.rfc4514_string()}")
        print(
            f"         serial={issued.cert.serial_number:x} expires={issued.cert.not_valid_after_utc.date()}"
        )

    _rule("2. Envelope")
    document = simple_pdf(
        "Mutual Non-Disclosure Agreement (synthetic)",
        [
            "This document is synthetic test data created for a work-sample submission.",
            "It contains no client information and no real personal data.",
            "",
            "1. Purpose",
            "The parties will exchange technical information to evaluate a",
            "document signing integration.",
            "",
            "2. Confidentiality",
            "Each party keeps the other party's information confidential for",
            "three years from the date of disclosure.",
            "",
            "3. Signatures",
            "This agreement is signed in order: Alice Example, then Bob Example.",
        ],
    )
    (output_dir / "document.pdf").write_bytes(document)
    print(f"document  {len(document)} bytes -> document.pdf")

    envelope = Envelope("mutual-nda.pdf", document)
    envelope.add_participant("alice", "Alice Example", "alice@example.com")
    envelope.add_participant("bob", "Bob Example", "bob@example.com")
    envelope.send()
    print("sent     ", envelope.status())

    alice_signature = envelope.sign(
        "alice", cert=alice.cert, key=alice.key, request_id="alice-1"
    )
    print("signed   ", envelope.status())

    # Idempotent retry: the same request id must not create a second signature.
    alice_retry = envelope.sign(
        "alice", cert=alice.cert, key=alice.key, request_id="alice-1"
    )
    assert alice_retry.signature == alice_signature.signature

    _rule("3. Verify Alice's signature")
    alice_result = verify(
        document,
        alice_signature,
        root=pki.root,
        intermediate=pki.intermediate,
        signer_cert=alice.cert,
        expected_workflow_id=envelope.id,
        crl=pki.crl(),
    )
    _print_result(alice_result)

    bob_signature = envelope.sign("bob", cert=bob.cert, key=bob.key, request_id="bob-1")
    print("\ncompleted", envelope.status())

    _rule("4. Verify Bob's signature")
    bob_result = verify(
        document,
        bob_signature,
        root=pki.root,
        intermediate=pki.intermediate,
        signer_cert=bob.cert,
        expected_workflow_id=envelope.id,
        crl=pki.crl(),
    )
    _print_result(bob_result)

    _rule("5. Tamper test (one byte changed)")
    tampered = document.replace(b"three years", b"thirty year", 1)
    tamper_result = verify(
        tampered,
        bob_signature,
        root=pki.root,
        intermediate=pki.intermediate,
        signer_cert=bob.cert,
        expected_workflow_id=envelope.id,
        crl=pki.crl(),
    )
    _print_result(tamper_result)

    _rule("6. Revocation test")
    pki.revocations.revoke(bob.cert, reason=x509.ReasonFlags.cessation_of_operation)
    revoked_crl = pki.crl()
    revoked_result = verify(
        document,
        bob_signature,
        root=pki.root,
        intermediate=pki.intermediate,
        signer_cert=bob.cert,
        expected_workflow_id=envelope.id,
        crl=revoked_crl,
    )
    _print_result(revoked_result)

    _rule("7. Audit trail")
    audit_ok, audit_detail = envelope.audit.verify()
    print(f"intact   {audit_detail}")
    forged = envelope.audit.events
    forged[3]["type"] = "signature.removed"
    broken_ok, broken_detail = envelope.audit.verify(forged)
    print(f"tampered {broken_detail}")

    _rule("8. Written artifacts")
    write_credentials(output_dir / "pki", pki.root, "root-ca")
    write_credentials(output_dir / "pki", pki.intermediate, "issuing-ca")
    write_credentials(output_dir / "pki", alice, "alice")
    write_credentials(output_dir / "pki", bob, "bob")
    (output_dir / "pki" / "issuing-ca.crl.pem").write_bytes(
        revoked_crl.public_bytes(serialization.Encoding.PEM)
    )
    (output_dir / "alice.signature.json").write_text(
        alice_signature.to_json(), encoding="utf-8"
    )
    (output_dir / "bob.signature.json").write_text(
        bob_signature.to_json(), encoding="utf-8"
    )
    (output_dir / "audit-log.json").write_text(
        json.dumps(envelope.audit.events, indent=2), encoding="utf-8"
    )
    for path in sorted(output_dir.rglob("*")):
        if path.is_file():
            print(f"{path.name:28s} {path.stat().st_size:>7d} bytes")

    _rule("Summary")
    rows = [
        ("alice signature valid", alice_result.ok),
        ("bob signature valid", bob_result.ok),
        ("tampered document rejected", not tamper_result.ok),
        ("revoked signer rejected", not revoked_result.ok),
        ("audit chain intact", audit_ok),
        ("audit tamper detected", not broken_ok),
    ]
    for label, value in rows:
        print(f"{'PASS' if value else 'FAIL'}  {label}")
    return 0 if all(value for _, value in rows) else 1


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="signing-workflow")
    parser.add_argument(
        "command",
        nargs="?",
        default="demo",
        choices=["demo"],
        help="demo: build a PKI, run a two-party envelope, verify, and test failures",
    )
    parser.add_argument(
        "--out",
        default="artifacts",
        help="directory for generated documents and signatures (default: artifacts)",
    )
    args = parser.parse_args(argv)
    return demo(Path(args.out))
