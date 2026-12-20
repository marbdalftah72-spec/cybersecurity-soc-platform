"""Persistence: an in-memory store with atomic JSON snapshot save/load.

The store keeps every collection in dictionaries keyed by id, which makes
lookups O(1) and keeps the whole platform runnable with zero infrastructure.
Snapshots are written to a temporary file and renamed, so a crash mid-write
never corrupts the previous snapshot.
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

from .models import (Alert, Asset, Event, Incident, Indicator, Playbook,
                     User, Vulnerability)

COLLECTIONS = ("events", "alerts", "incidents", "assets", "indicators",
               "vulnerabilities", "playbooks", "users")


class Store:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.events: dict[str, Event] = {}
        self.alerts: dict[str, Alert] = {}
        self.incidents: dict[str, Incident] = {}
        self.assets: dict[str, Asset] = {}
        self.indicators: dict[str, Indicator] = {}
        self.vulnerabilities: dict[str, Vulnerability] = {}
        self.playbooks: dict[str, Playbook] = {}
        self.users: dict[str, User] = {}
        self.audit_entries: list[dict[str, Any]] = []

    # -- generic helpers -------------------------------------------------
    def collection(self, name: str) -> dict[str, Any]:
        if name not in COLLECTIONS:
            raise KeyError(f"unknown collection: {name}")
        return getattr(self, name)

    def add(self, name: str, item: Any) -> Any:
        with self._lock:
            self.collection(name)[item.id] = item
            return item

    def get(self, name: str, item_id: str) -> Any | None:
        return self.collection(name).get(item_id)

    def remove(self, name: str, item_id: str) -> bool:
        with self._lock:
            return self.collection(name).pop(item_id, None) is not None

    def all(self, name: str) -> list[Any]:
        return list(self.collection(name).values())

    def counts(self) -> dict[str, int]:
        result = {name: len(self.collection(name)) for name in COLLECTIONS}
        result["audit_entries"] = len(self.audit_entries)
        return result

    def clear(self) -> None:
        with self._lock:
            for name in COLLECTIONS:
                self.collection(name).clear()
            self.audit_entries.clear()

    # -- snapshot persistence --------------------------------------------
    def to_snapshot(self) -> dict[str, Any]:
        return {
            "version": 1,
            "events": [e.to_dict() for e in self.events.values()],
            "alerts": [a.to_dict() for a in self.alerts.values()],
            "incidents": [i.to_dict() for i in self.incidents.values()],
            "assets": [a.to_dict() for a in self.assets.values()],
            "indicators": [i.to_dict() for i in self.indicators.values()],
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities.values()],
            "playbooks": [p.to_dict() for p in self.playbooks.values()],
            "users": [u.to_dict() for u in self.users.values()],
            "audit_entries": list(self.audit_entries),
        }

    def load_snapshot(self, snapshot: dict[str, Any]) -> None:
        factories = {"events": Event, "alerts": Alert, "incidents": Incident,
                     "assets": Asset, "indicators": Indicator,
                     "vulnerabilities": Vulnerability, "playbooks": Playbook,
                     "users": User}
        with self._lock:
            self.clear()
            for name, factory in factories.items():
                for row in snapshot.get(name, []):
                    item = factory.from_dict(row)
                    self.collection(name)[item.id] = item
            self.audit_entries = list(snapshot.get("audit_entries", []))

    def save(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(json.dumps(self.to_snapshot(), indent=2, sort_keys=True),
                       encoding="utf-8")
        os.replace(tmp, target)
        return target

    def load(self, path: str | Path) -> bool:
        target = Path(path)
        if not target.exists():
            return False
        self.load_snapshot(json.loads(target.read_text(encoding="utf-8")))
        return True

    def prune_events(self, max_events: int) -> int:
        """Drop the oldest events beyond the retention limit; returns count."""
        with self._lock:
            excess = len(self.events) - max_events
            if excess <= 0:
                return 0
            oldest = sorted(self.events.values(), key=lambda e: e.timestamp)[:excess]
            for event in oldest:
                del self.events[event.id]
            return excess
