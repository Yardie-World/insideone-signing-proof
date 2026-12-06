"""Append-only, hash-chained audit log.

Every event commits to the previous event's digest, so removing, reordering or
editing an event breaks verification at the first altered record.
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
from typing import Any, Iterator

from .signing import canonical_json


class AuditLog:
    def __init__(self) -> None:
        self._events: list[dict[str, Any]] = []

    def __len__(self) -> int:
        return len(self._events)

    def __iter__(self) -> Iterator[dict[str, Any]]:
        return iter(self._events)

    @property
    def events(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self._events)

    @property
    def head(self) -> str:
        return self._events[-1]["hash"] if self._events else "0" * 64

    def append(
        self, event_type: str, *, actor: str | None = None, **data: Any
    ) -> dict[str, Any]:
        payload = {
            "seq": len(self._events) + 1,
            "at": dt.datetime.now(dt.timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
            "type": event_type,
            "actor": actor,
            "data": data,
            "prev": self.head,
        }
        record = {
            **payload,
            "hash": hashlib.sha256(canonical_json(payload)).hexdigest(),
        }
        self._events.append(record)
        return copy.deepcopy(record)

    def verify(self, events: list[dict[str, Any]] | None = None) -> tuple[bool, str]:
        """Recompute the chain. Returns (ok, detail)."""
        records = events if events is not None else self._events
        previous = "0" * 64
        for index, record in enumerate(records, start=1):
            if record.get("seq") != index:
                return False, f"event {index}: bad sequence number"
            if record.get("prev") != previous:
                return False, f"event {index}: broken link to previous event"
            payload = {key: value for key, value in record.items() if key != "hash"}
            expected = hashlib.sha256(canonical_json(payload)).hexdigest()
            if record.get("hash") != expected:
                return False, f"event {index}: content does not match its hash"
            previous = record["hash"]
        return True, f"{len(records)} events, chain intact"
