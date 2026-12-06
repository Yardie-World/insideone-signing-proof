"""Ordered, multi-party signing envelope.

Rules enforced here are the ones that usually break real signing flows:
sequential order, no signing after a decline, no signing a document that
changed after it was sent, and idempotent retries.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from .audit import AuditLog
from .ca import certificate_email
from .signing import Signature, new_workflow_id, sha256_hex, sign_document


class WorkflowError(RuntimeError):
    """A caller tried an operation the envelope does not allow."""


class State(str, Enum):
    DRAFT = "draft"
    SENT = "sent"
    PARTIALLY_SIGNED = "partially_signed"
    COMPLETED = "completed"
    DECLINED = "declined"


@dataclass(frozen=True)
class Participant:
    id: str
    name: str
    email: str
    order: int


@dataclass
class Envelope:
    document_name: str
    document: bytes
    participants: list[Participant] = field(default_factory=list)
    id: str = field(default_factory=new_workflow_id)
    state: State = State.DRAFT
    signatures: dict[str, Signature] = field(default_factory=dict)
    audit: AuditLog = field(default_factory=AuditLog)
    _document_hash: str = ""
    _processed_requests: set[tuple[str, str]] = field(default_factory=set)
    _declined_reason: str | None = None

    def __post_init__(self) -> None:
        self.audit.append(
            "envelope.created",
            document=self.document_name,
            document_sha256=sha256_hex(self.document),
            size=len(self.document),
        )

    # -- setup -----------------------------------------------------------
    def add_participant(self, id: str, name: str, email: str) -> Participant:
        if self.state is not State.DRAFT:
            raise WorkflowError("participants cannot change after the envelope is sent")
        if any(p.id == id for p in self.participants):
            raise WorkflowError(f"duplicate participant id {id!r}")
        participant = Participant(
            id=id, name=name, email=email, order=len(self.participants) + 1
        )
        self.participants.append(participant)
        self.audit.append(
            "participant.added", actor=email, participant=id, order=participant.order
        )
        return participant

    # -- lifecycle -------------------------------------------------------
    def send(self) -> None:
        if self.state is not State.DRAFT:
            raise WorkflowError(f"cannot send from state {self.state.value}")
        if not self.participants:
            raise WorkflowError("envelope has no participants")
        self._document_hash = sha256_hex(self.document)
        self.state = State.SENT
        self.audit.append(
            "envelope.sent",
            recipients=[p.email for p in self.participants],
            document_sha256=self._document_hash,
        )

    @property
    def next_signer(self) -> Participant | None:
        for participant in sorted(self.participants, key=lambda p: p.order):
            if participant.id not in self.signatures:
                return participant
        return None

    def sign(
        self,
        participant_id: str,
        *,
        cert: x509.Certificate,
        key: rsa.RSAPrivateKey,
        request_id: str | None = None,
    ) -> Signature:
        if self.state not in (
            State.SENT,
            State.PARTIALLY_SIGNED,
            State.COMPLETED,
        ):
            raise WorkflowError(f"cannot sign from state {self.state.value}")

        participant = next(
            (p for p in self.participants if p.id == participant_id), None
        )
        if participant is None:
            raise WorkflowError(f"unknown participant {participant_id!r}")

        # Idempotency is scoped to the participant: a request id from one signer
        # must never return another signer's signature. This also covers a retry
        # of the final signature after the envelope has completed.
        if request_id and (participant.id, request_id) in self._processed_requests:
            return self.signatures[participant.id]

        if self.state is State.COMPLETED:
            raise WorkflowError("all participants have signed")

        expected = self.next_signer
        if expected is None:
            raise WorkflowError("all participants have signed")
        if participant.id != expected.id:
            raise WorkflowError(
                f"out of order: {expected.id!r} must sign before {participant.id!r}"
            )
        certificate_identity = certificate_email(cert)
        if certificate_identity != participant.email:
            raise WorkflowError(
                "certificate identity does not match the participant: "
                f"{certificate_identity!r} != {participant.email!r}"
            )
        if sha256_hex(self.document) != self._document_hash:
            raise WorkflowError("document changed after the envelope was sent")

        signature = sign_document(
            self.document,
            document_name=self.document_name,
            workflow_id=self.id,
            signer_id=participant.email,
            cert=cert,
            key=key,
        )
        self.signatures[participant.id] = signature
        if request_id:
            self._processed_requests.add((participant.id, request_id))

        self.audit.append(
            "signature.added",
            actor=participant.email,
            participant=participant.id,
            signature_sha256=sha256_hex(signature.signature),
            document_sha256=self._document_hash,
        )

        if len(self.signatures) == len(self.participants):
            self.state = State.COMPLETED
            self.audit.append(
                "envelope.completed",
                signatures=len(self.signatures),
            )
        else:
            self.state = State.PARTIALLY_SIGNED
        return signature

    def decline(self, participant_id: str, reason: str) -> None:
        if self.state not in (State.SENT, State.PARTIALLY_SIGNED):
            raise WorkflowError(f"cannot decline from state {self.state.value}")
        participant = next(
            (p for p in self.participants if p.id == participant_id), None
        )
        if participant is None:
            raise WorkflowError(f"unknown participant {participant_id!r}")
        self._declined_reason = reason
        self.state = State.DECLINED
        self.audit.append("envelope.declined", actor=participant.email, reason=reason)

    def status(self) -> dict:
        return {
            "id": self.id,
            "document": self.document_name,
            "state": self.state.value,
            "signed": [p.id for p in self.participants if p.id in self.signatures],
            "pending": [p.id for p in self.participants if p.id not in self.signatures],
            "events": len(self.audit),
        }
