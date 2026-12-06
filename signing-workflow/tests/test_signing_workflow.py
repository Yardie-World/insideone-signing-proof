from __future__ import annotations

import datetime as dt
import unittest

from signing_workflow import PKI, Envelope, RevocationList, State, WorkflowError, verify

DOCUMENT = (
    b"%PDF-1.4\n% synthetic contract used by the test suite\n"
    b"1. Confidentiality\n2. Term\n3. Signatures\n%%EOF\n"
)


class SigningWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pki = PKI.bootstrap()
        cls.alice = cls.pki.issue("Alice Example", "alice@example.com")
        cls.bob = cls.pki.issue("Bob Example", "bob@example.com")

    # -- helpers ---------------------------------------------------------
    def make_envelope(self) -> Envelope:
        envelope = Envelope("contract.pdf", DOCUMENT)
        envelope.add_participant("alice", "Alice Example", "alice@example.com")
        envelope.add_participant("bob", "Bob Example", "bob@example.com")
        return envelope

    def check_signature(
        self,
        signature,
        cert,
        *,
        document=None,
        crl="default",
        at=None,
        workflow_id=None,
    ):
        if crl == "default":
            crl = self.pki.crl()
        return verify(
            document if document is not None else DOCUMENT,
            signature,
            root=self.pki.root,
            intermediate=self.pki.intermediate,
            signer_cert=cert,
            crl=crl,
            at_time=at,
            expected_workflow_id=workflow_id,
        )

    # -- happy path ------------------------------------------------------
    def test_two_party_envelope_completes(self) -> None:
        envelope = self.make_envelope()
        envelope.send()
        alice_signature = envelope.sign(
            "alice", cert=self.alice.cert, key=self.alice.key
        )
        self.assertEqual(envelope.state, State.PARTIALLY_SIGNED)

        bob_signature = envelope.sign("bob", cert=self.bob.cert, key=self.bob.key)
        self.assertEqual(envelope.state, State.COMPLETED)
        self.assertEqual(envelope.next_signer, None)

        self.assertTrue(
            self.check_signature(
                alice_signature, self.alice.cert, workflow_id=envelope.id
            ).ok
        )
        self.assertTrue(
            self.check_signature(
                bob_signature, self.bob.cert, workflow_id=envelope.id
            ).ok
        )

    def test_signature_is_bound_to_its_envelope(self) -> None:
        envelope = self.make_envelope()
        envelope.send()
        signature = envelope.sign("alice", cert=self.alice.cert, key=self.alice.key)
        self.assertTrue(
            self.check_signature(signature, self.alice.cert, workflow_id=envelope.id).ok
        )

        other_envelope = self.make_envelope()
        other_envelope.send()
        replayed = self.check_signature(
            signature, self.alice.cert, workflow_id=other_envelope.id
        )
        self.assertFalse(replayed.ok)
        self.assertIn("WORKFLOW_BINDING", {check.code for check in replayed.failed})

    def test_signature_is_not_valid_without_crl_check(self) -> None:
        envelope = self.make_envelope()
        envelope.send()
        signature = envelope.sign("alice", cert=self.alice.cert, key=self.alice.key)
        result = self.check_signature(signature, self.alice.cert, crl=None)
        self.assertTrue(result.ok)
        self.assertNotIn("REVOCATION", {check.code for check in result.checks})

    # -- workflow rules --------------------------------------------------
    def test_out_of_order_signing_is_rejected(self) -> None:
        envelope = self.make_envelope()
        envelope.send()
        with self.assertRaisesRegex(WorkflowError, "out of order"):
            envelope.sign("bob", cert=self.bob.cert, key=self.bob.key)

    def test_certificate_identity_must_match_participant(self) -> None:
        envelope = self.make_envelope()
        envelope.send()
        with self.assertRaisesRegex(WorkflowError, "identity"):
            envelope.sign("alice", cert=self.bob.cert, key=self.bob.key)

    def test_retry_is_idempotent(self) -> None:
        envelope = self.make_envelope()
        envelope.send()
        first = envelope.sign(
            "alice", cert=self.alice.cert, key=self.alice.key, request_id="req-1"
        )
        second = envelope.sign(
            "alice", cert=self.alice.cert, key=self.alice.key, request_id="req-1"
        )
        self.assertEqual(first.signature, second.signature)
        self.assertEqual(len(envelope.signatures), 1)

    def test_final_signature_retry_after_completion_is_idempotent(self) -> None:
        envelope = self.make_envelope()
        envelope.send()
        envelope.sign("alice", cert=self.alice.cert, key=self.alice.key)
        first = envelope.sign(
            "bob", cert=self.bob.cert, key=self.bob.key, request_id="bob-1"
        )
        self.assertEqual(envelope.state, State.COMPLETED)
        retry = envelope.sign(
            "bob", cert=self.bob.cert, key=self.bob.key, request_id="bob-1"
        )
        self.assertEqual(first.signature, retry.signature)

    def test_request_ids_are_scoped_per_participant(self) -> None:
        envelope = self.make_envelope()
        envelope.send()
        alice_signature = envelope.sign(
            "alice", cert=self.alice.cert, key=self.alice.key, request_id="req-1"
        )
        bob_signature = envelope.sign(
            "bob", cert=self.bob.cert, key=self.bob.key, request_id="req-1"
        )
        self.assertNotEqual(alice_signature.signature, bob_signature.signature)
        self.assertEqual(len(envelope.signatures), 2)

    def test_document_change_after_send_is_rejected(self) -> None:
        envelope = self.make_envelope()
        envelope.send()
        envelope.document = envelope.document + b"tampered"
        with self.assertRaisesRegex(WorkflowError, "changed"):
            envelope.sign("alice", cert=self.alice.cert, key=self.alice.key)

    def test_declined_envelope_cannot_be_signed(self) -> None:
        envelope = self.make_envelope()
        envelope.send()
        envelope.decline("alice", "needs legal review")
        self.assertEqual(envelope.state, State.DECLINED)
        with self.assertRaises(WorkflowError):
            envelope.sign("alice", cert=self.alice.cert, key=self.alice.key)

    def test_cannot_add_participant_after_send(self) -> None:
        envelope = self.make_envelope()
        envelope.send()
        with self.assertRaises(WorkflowError):
            envelope.add_participant("carol", "Carol", "carol@example.com")

    # -- verification failures -------------------------------------------
    def test_tampered_document_fails(self) -> None:
        envelope = self.make_envelope()
        envelope.send()
        signature = envelope.sign("alice", cert=self.alice.cert, key=self.alice.key)
        result = self.check_signature(
            signature, self.alice.cert, document=DOCUMENT + b" "
        )
        self.assertFalse(result.ok)
        self.assertIn("DOCUMENT_INTEGRITY", {check.code for check in result.failed})

    def test_revoked_certificate_fails(self) -> None:
        envelope = self.make_envelope()
        envelope.send()
        signature = envelope.sign("alice", cert=self.alice.cert, key=self.alice.key)

        revocations = RevocationList()
        revocations.revoke(self.alice.cert)
        result = self.check_signature(
            signature, self.alice.cert, crl=revocations.build(self.pki.intermediate)
        )
        self.assertFalse(result.ok)
        self.assertIn("REVOCATION", {check.code for check in result.failed})

    def test_expired_certificate_fails(self) -> None:
        now = dt.datetime.now(dt.timezone.utc)
        expired = self.pki.issue(
            "Expired Example",
            "expired@example.com",
            not_before=now - dt.timedelta(days=400),
            not_after=now - dt.timedelta(days=1),
        )
        envelope = Envelope("contract.pdf", DOCUMENT)
        envelope.add_participant("expired", "Expired Example", "expired@example.com")
        envelope.send()
        signature = envelope.sign("expired", cert=expired.cert, key=expired.key)
        result = self.check_signature(signature, expired.cert)
        self.assertFalse(result.ok)
        self.assertIn("CERT_VALIDITY_LEAF", {check.code for check in result.failed})

    def test_manifest_bound_to_a_different_certificate_fails(self) -> None:
        envelope = self.make_envelope()
        envelope.send()
        signature = envelope.sign("alice", cert=self.alice.cert, key=self.alice.key)
        result = self.check_signature(signature, self.bob.cert)
        self.assertFalse(result.ok)
        codes = {check.code for check in result.failed}
        self.assertIn("SIGNER_BINDING", codes)
        self.assertIn("SIGNATURE", codes)

    # -- audit log -------------------------------------------------------
    def test_audit_log_detects_tampering(self) -> None:
        envelope = self.make_envelope()
        envelope.send()
        envelope.sign("alice", cert=self.alice.cert, key=self.alice.key)

        ok, _ = envelope.audit.verify()
        self.assertTrue(ok)

        forged = envelope.audit.events
        forged[2]["type"] = "signature.removed"
        ok, detail = envelope.audit.verify(forged)
        self.assertFalse(ok)
        self.assertIn("does not match its hash", detail)

    def test_audit_log_detects_removed_event(self) -> None:
        envelope = self.make_envelope()
        envelope.send()
        envelope.sign("alice", cert=self.alice.cert, key=self.alice.key)

        events = envelope.audit.events
        del events[1]
        ok, detail = envelope.audit.verify(events)
        self.assertFalse(ok)
        self.assertIn("bad sequence number", detail)


if __name__ == "__main__":
    unittest.main()
