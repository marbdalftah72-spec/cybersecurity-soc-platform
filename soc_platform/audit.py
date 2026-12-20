"""Tamper-evident audit log using a SHA-256 hash chain.

Each entry commits to the hash of the previous entry, so editing or
deleting any historical record breaks verification of the whole chain.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from .models import utcnow

GENESIS = "0" * 64


def _entry_hash(entry: dict[str, Any]) -> str:
    payload = {k: entry[k] for k in
               ("seq", "at", "actor", "action", "target", "details",
                "previous_hash")}
    canonical = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


class AuditLog:
    def __init__(self, entries: list[dict[str, Any]] | None = None) -> None:
        self.entries: list[dict[str, Any]] = list(entries or [])

    def record(self, actor: str, action: str, target: str = "",
               details: dict[str, Any] | None = None) -> dict[str, Any]:
        previous = self.entries[-1]["hash"] if self.entries else GENESIS
        entry: dict[str, Any] = {
            "seq": len(self.entries) + 1,
            "at": utcnow().isoformat(),
            "actor": actor, "action": action, "target": target,
            "details": details or {}, "previous_hash": previous,
        }
        entry["hash"] = _entry_hash(entry)
        self.entries.append(entry)
        return entry

    def verify(self) -> dict[str, Any]:
        previous = GENESIS
        for index, entry in enumerate(self.entries, start=1):
            if entry.get("seq") != index:
                return {"valid": False, "broken_at": index,
                        "reason": "sequence gap"}
            if entry.get("previous_hash") != previous:
                return {"valid": False, "broken_at": index,
                        "reason": "previous hash mismatch"}
            if _entry_hash(entry) != entry.get("hash"):
                return {"valid": False, "broken_at": index,
                        "reason": "entry hash mismatch"}
            previous = entry["hash"]
        return {"valid": True, "entries": len(self.entries),
                "head": previous}

    def query(self, actor: str = "", action: str = "",
              target: str = "") -> list[dict[str, Any]]:
        result = self.entries
        if actor:
            result = [e for e in result if e["actor"] == actor]
        if action:
            result = [e for e in result if e["action"] == action]
        if target:
            result = [e for e in result if e["target"] == target]
        return list(result)

    def tail(self, count: int = 20) -> list[dict[str, Any]]:
        return self.entries[-count:]
