"""Alert triage: acknowledgement, suppression, prioritization, search."""
from __future__ import annotations

from datetime import datetime, timedelta

from .models import Alert, AlertStatus, Severity, utcnow
from .validation import ValidationError


class AlertManager:
    def __init__(self, dedupe_window_minutes: int = 15) -> None:
        self.dedupe_window_minutes = dedupe_window_minutes
        self._suppressions: list[dict] = []

    # -- lifecycle -------------------------------------------------------
    def acknowledge(self, alert: Alert) -> Alert:
        if alert.status is not AlertStatus.OPEN:
            raise ValidationError(f"only open alerts can be acknowledged "
                                  f"(current: {alert.status.value})")
        alert.status = AlertStatus.ACKNOWLEDGED
        alert.updated_at = utcnow()
        return alert

    def resolve(self, alert: Alert, false_positive: bool = False) -> Alert:
        if alert.status in (AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE):
            raise ValidationError("alert is already resolved")
        alert.status = (AlertStatus.FALSE_POSITIVE if false_positive
                        else AlertStatus.RESOLVED)
        alert.updated_at = utcnow()
        return alert

    def suppress(self, alert: Alert) -> Alert:
        alert.status = AlertStatus.SUPPRESSED
        alert.updated_at = utcnow()
        return alert

    # -- suppression rules -------------------------------------------------
    def add_suppression(self, rule_id: str = "", src_ip: str = "",
                        hostname: str = "", hours: int = 24,
                        reason: str = "") -> dict:
        if not (rule_id or src_ip or hostname):
            raise ValidationError("a suppression needs a rule, IP or hostname")
        entry = {"rule_id": rule_id, "src_ip": src_ip, "hostname": hostname,
                 "reason": reason,
                 "expires_at": (utcnow() + timedelta(hours=hours)).isoformat()}
        self._suppressions.append(entry)
        return entry

    def is_suppressed(self, alert: Alert, at: datetime | None = None) -> bool:
        at = at or utcnow()
        for entry in self._suppressions:
            if datetime.fromisoformat(entry["expires_at"]) <= at:
                continue
            if entry["rule_id"] and entry["rule_id"] != alert.rule_id:
                continue
            if entry["src_ip"] and entry["src_ip"] != alert.src_ip:
                continue
            if entry["hostname"] and entry["hostname"] != alert.hostname:
                continue
            return True
        return False

    def list_suppressions(self) -> list[dict]:
        return list(self._suppressions)

    # -- deduplication & priority ------------------------------------------
    def is_duplicate(self, candidate: Alert, existing: list[Alert]) -> bool:
        window = timedelta(minutes=self.dedupe_window_minutes)
        for alert in existing:
            if (alert.rule_id == candidate.rule_id
                    and alert.src_ip == candidate.src_ip
                    and alert.hostname == candidate.hostname
                    and alert.status in (AlertStatus.OPEN,
                                         AlertStatus.ACKNOWLEDGED)
                    and abs((candidate.created_at - alert.created_at)) <= window):
                return True
        return False

    def priority(self, alert: Alert, asset_criticality: int = 3) -> float:
        age_hours = max(0.0, (utcnow() - alert.created_at).total_seconds() / 3600)
        age_bonus = min(20.0, age_hours * 2)
        return round(alert.severity.weight + alert.score * 0.3
                     + (asset_criticality - 1) * 4 + age_bonus, 2)

    def sort_by_priority(self, alerts: list[Alert]) -> list[Alert]:
        return sorted(alerts, key=lambda a: self.priority(a), reverse=True)

    def filter_alerts(self, alerts: list[Alert], severity: Severity | None = None,
                      status: AlertStatus | None = None,
                      query: str = "") -> list[Alert]:
        result = alerts
        if severity is not None:
            result = [a for a in result if a.severity is severity]
        if status is not None:
            result = [a for a in result if a.status is status]
        if query:
            needle = query.lower()
            result = [a for a in result
                      if needle in a.title.lower()
                      or needle in a.description.lower()
                      or needle in a.src_ip
                      or needle in a.hostname.lower()
                      or any(needle in tag.lower() for tag in a.tags)]
        return result
