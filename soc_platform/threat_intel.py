"""Threat intelligence: IOC storage, matching and feed import."""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta
from typing import Any, Iterable
from urllib.parse import urlparse

from .models import Event, Indicator, Severity, utcnow
from .validation import ValidationError, validate_indicator, validate_range


class ThreatIntel:
    def __init__(self) -> None:
        self.indicators: dict[str, Indicator] = {}
        self._index: dict[tuple[str, str], str] = {}

    def add(self, indicator_type: str, value: str,
            severity: Severity = Severity.HIGH, confidence: int = 80,
            source: str = "manual", description: str = "",
            tags: list[str] | None = None,
            ttl_days: int | None = None) -> Indicator:
        normalized = validate_indicator(indicator_type, value)
        kind = indicator_type.strip().lower()
        key = (kind, normalized)
        if key in self._index:
            existing = self.indicators[self._index[key]]
            existing.confidence = max(existing.confidence, confidence)
            return existing
        indicator = Indicator(
            indicator_type=kind, value=normalized, severity=severity,
            confidence=int(validate_range(confidence, 0, 100, "confidence")),
            source=source, description=description, tags=list(tags or []),
            expires_at=(utcnow() + timedelta(days=ttl_days)
                        if ttl_days else None))
        self.indicators[indicator.id] = indicator
        self._index[key] = indicator.id
        return indicator

    def remove(self, indicator_id: str) -> bool:
        indicator = self.indicators.pop(indicator_id, None)
        if indicator is None:
            return False
        self._index.pop((indicator.indicator_type, indicator.value), None)
        return True

    def lookup(self, indicator_type: str, value: str,
               at: datetime | None = None) -> Indicator | None:
        try:
            normalized = validate_indicator(indicator_type, value)
        except ValidationError:
            return None
        indicator_id = self._index.get((indicator_type.lower(), normalized))
        if indicator_id is None:
            return None
        indicator = self.indicators[indicator_id]
        return indicator if indicator.is_active(at) else None

    def match_event(self, event: Event) -> list[Indicator]:
        """Return every active IOC that appears anywhere in the event."""
        candidates: list[tuple[str, str]] = []
        for ip in (event.src_ip, event.dst_ip):
            if ip:
                candidates.append(("ip", ip))
        if event.domain:
            candidates.append(("domain", event.domain))
            parts = event.domain.split(".")
            for index in range(1, len(parts) - 1):  # parent domains
                candidates.append(("domain", ".".join(parts[index:])))
        if event.file_hash:
            candidates.append(("hash", event.file_hash))
        if event.url:
            candidates.append(("url", event.url))
            host = urlparse(event.url).hostname
            if host:
                candidates.append(("domain", host))
        matches: dict[str, Indicator] = {}
        for kind, value in candidates:
            found = self.lookup(kind, value, at=event.timestamp)
            if found is not None:
                matches[found.id] = found
        return list(matches.values())

    def import_feed(self, rows: Iterable[dict[str, Any]],
                    source: str = "feed") -> dict[str, int]:
        added = skipped = 0
        for row in rows:
            try:
                self.add(str(row.get("type") or row.get("indicator_type", "")),
                         str(row.get("value", "")),
                         severity=Severity.parse(row.get("severity", "high")),
                         confidence=int(row.get("confidence", 80)),
                         source=str(row.get("source", source)),
                         description=str(row.get("description", "")))
                added += 1
            except (ValidationError, ValueError):
                skipped += 1
        return {"added": added, "skipped": skipped}

    def import_json(self, text: str, source: str = "json-feed") -> dict[str, int]:
        data = json.loads(text)
        rows = data if isinstance(data, list) else data.get("indicators", [])
        return self.import_feed(rows, source=source)

    def import_csv(self, text: str, source: str = "csv-feed") -> dict[str, int]:
        return self.import_feed(csv.DictReader(io.StringIO(text)), source=source)

    def purge_expired(self, at: datetime | None = None) -> int:
        at = at or utcnow()
        expired = [i.id for i in self.indicators.values() if not i.is_active(at)]
        for indicator_id in expired:
            self.remove(indicator_id)
        return len(expired)

    def summary(self) -> dict[str, Any]:
        by_type: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        for indicator in self.indicators.values():
            by_type[indicator.indicator_type] = \
                by_type.get(indicator.indicator_type, 0) + 1
            by_severity[indicator.severity.value] = \
                by_severity.get(indicator.severity.value, 0) + 1
        return {"total": len(self.indicators), "by_type": by_type,
                "by_severity": by_severity,
                "active": sum(1 for i in self.indicators.values()
                              if i.is_active())}

    def sync_from(self, indicators: Iterable[Indicator]) -> None:
        """Rebuild the index from persisted indicators (used after load)."""
        self.indicators.clear()
        self._index.clear()
        for indicator in indicators:
            self.indicators[indicator.id] = indicator
            self._index[(indicator.indicator_type, indicator.value)] = indicator.id
