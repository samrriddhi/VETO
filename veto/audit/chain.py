"""SHA-256-chained audit entries; do not store raw personal information."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass


@dataclass(frozen=True)
class AuditEntry:
    event_type: str
    masked_payload: dict
    previous_hash: str
    event_hash: str


def canonical(event_type: str, masked_payload: dict, previous_hash: str) -> str:
    return json.dumps(
        {
            "event_type": event_type,
            "payload": masked_payload,
            "previous_hash": previous_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def new_entry(
    event_type: str, masked_payload: dict, previous_hash: str = "0" * 64
) -> AuditEntry:
    payload = canonical(event_type, masked_payload, previous_hash)
    return AuditEntry(
        event_type,
        masked_payload,
        previous_hash,
        hashlib.sha256(payload.encode()).hexdigest(),
    )


def verify_chain(entries: list[AuditEntry]) -> bool:
    previous = "0" * 64
    for entry in entries:
        if entry.previous_hash != previous:
            return False
        expected = new_entry(entry.event_type, entry.masked_payload, previous)
        if entry.event_hash != expected.event_hash:
            return False
        previous = entry.event_hash
    return True
