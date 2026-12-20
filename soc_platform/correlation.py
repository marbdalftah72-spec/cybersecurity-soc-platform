"""Alert correlation: grouping related alerts into incident candidates."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from typing import Iterable

from .models import Alert, AlertStatus, Severity
from .utils import group_by


@dataclass
class CorrelationGroup:
    key: str
    alerts: list[Alert] = field(default_factory=list)

    @property
    def score(self) -> float:
        base = sum(a.severity.weight for a in self.alerts)
        diversity = 10 * len({a.rule_id for a in self.alerts if a.rule_id})
        return float(base + diversity)

    @property
    def severity(self) -> Severity:
        return max((a.severity for a in self.alerts),
                   key=lambda s: s.rank, default=Severity.INFO)

    @property
    def src_ips(self) -> list[str]:
        return sorted({a.src_ip for a in self.alerts if a.src_ip})

    @property
    def asset_ids(self) -> list[str]:
        return sorted({a.asset_id for a in self.alerts if a.asset_id})

    def summary(self) -> dict:
        return {"key": self.key, "alert_count": len(self.alerts),
                "score": self.score, "severity": self.severity.value,
                "src_ips": self.src_ips, "asset_ids": self.asset_ids,
                "rules": sorted({a.rule_id for a in self.alerts if a.rule_id}),
                "titles": sorted({a.title for a in self.alerts})}


def correlate(alerts: Iterable[Alert], window_minutes: int = 60,
              min_alerts: int = 3) -> list[CorrelationGroup]:
    """Group open alerts sharing a source IP or asset inside a time window."""
    open_alerts = [a for a in alerts if a.status in
                   (AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED)]
    groups: list[CorrelationGroup] = []
    seen_alert_ids: set[str] = set()

    def key_of(alert: Alert) -> str:
        if alert.src_ip:
            return f"ip:{alert.src_ip}"
        if alert.asset_id:
            return f"asset:{alert.asset_id}"
        if alert.hostname:
            return f"host:{alert.hostname}"
        return f"rule:{alert.rule_id or alert.title}"

    for key, bucket in group_by(open_alerts, key_of).items():
        bucket.sort(key=lambda a: a.created_at)
        window = timedelta(minutes=window_minutes)
        start = 0
        while start < len(bucket):
            group_alerts = [a for a in bucket[start:]
                            if a.created_at - bucket[start].created_at <= window]
            if len(group_alerts) >= min_alerts:
                fresh = [a for a in group_alerts if a.id not in seen_alert_ids]
                if len(fresh) >= min_alerts:
                    groups.append(CorrelationGroup(key=key, alerts=fresh))
                    seen_alert_ids.update(a.id for a in fresh)
                start += len(group_alerts)
            else:
                start += 1
    return sorted(groups, key=lambda g: g.score, reverse=True)


def risk_score(alerts: Iterable[Alert], asset_criticality: int = 3,
               internet_facing: bool = False) -> float:
    """A 0-100 risk score blending severity, volume and asset exposure."""
    alerts = list(alerts)
    if not alerts:
        return 0.0
    severity_part = max(a.severity.weight for a in alerts)  # up to 70
    volume_part = min(15.0, 3.0 * len(alerts))
    asset_part = (asset_criticality - 1) * 2.5            # up to 10
    exposure_part = 5.0 if internet_facing else 0.0
    return round(min(100.0, severity_part + volume_part + asset_part
                     + exposure_part), 2)
