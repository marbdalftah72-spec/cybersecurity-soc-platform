"""Operational metrics: volumes, MTTR, SLA compliance, analyst workload."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta

from .incidents import IncidentManager
from .models import Alert, AlertStatus, Event, Incident, utcnow
from .utils import average, count_by, median, percent


def alert_metrics(alerts: list[Alert]) -> dict:
    return {
        "total": len(alerts),
        "by_severity": count_by(alerts, lambda a: a.severity.value),
        "by_status": count_by(alerts, lambda a: a.status.value),
        "by_rule": count_by([a for a in alerts if a.rule_id],
                            lambda a: a.rule_id),
        "open": sum(1 for a in alerts if a.status is AlertStatus.OPEN),
        "false_positive_rate": percent(
            sum(1 for a in alerts
                if a.status is AlertStatus.FALSE_POSITIVE), len(alerts)),
    }


def incident_metrics(incidents: list[Incident],
                     manager: IncidentManager | None = None) -> dict:
    manager = manager or IncidentManager()
    closed = [i for i in incidents if i.closed_at is not None]
    durations = [(i.closed_at - i.created_at).total_seconds() / 60
                 for i in closed if i.closed_at]
    breached = sum(1 for i in incidents if manager.sla_state(i)["breached"])
    return {
        "total": len(incidents),
        "open": sum(1 for i in incidents if i.status.is_open),
        "closed": len(closed),
        "by_severity": count_by(incidents, lambda i: i.severity.value),
        "by_status": count_by(incidents, lambda i: i.status.value),
        "mttr_minutes": average(durations),
        "median_resolution_minutes": median(durations),
        "sla_breached": breached,
        "sla_compliance_percent": percent(len(incidents) - breached,
                                          len(incidents)),
        "unassigned_open": sum(1 for i in incidents
                               if i.status.is_open and not i.assignee),
    }


def event_metrics(events: list[Event], hours: int = 24,
                  at: datetime | None = None) -> dict:
    at = at or utcnow()
    window_start = at - timedelta(hours=hours)
    recent = [e for e in events if e.timestamp >= window_start]
    hourly: Counter[str] = Counter(
        e.timestamp.strftime("%Y-%m-%dT%H:00") for e in recent)
    return {
        "total": len(events),
        f"last_{hours}h": len(recent),
        "by_source": count_by(recent, lambda e: e.source),
        "by_type": count_by(recent, lambda e: e.event_type),
        "by_severity": count_by(recent, lambda e: e.severity.value),
        "unique_src_ips": len({e.src_ip for e in recent if e.src_ip}),
        "top_src_ips": Counter(e.src_ip for e in recent if e.src_ip)
        .most_common(10),
        "bytes_out_total": sum(e.bytes_out for e in recent),
        "bytes_in_total": sum(e.bytes_in for e in recent),
        "hourly": dict(sorted(hourly.items())),
    }


def workload_metrics(incidents: list[Incident]) -> dict:
    open_incidents = [i for i in incidents if i.status.is_open]
    return {
        "open_by_assignee": count_by(
            [i for i in open_incidents if i.assignee], lambda i: i.assignee),
        "unassigned": sum(1 for i in open_incidents if not i.assignee),
        "critical_open": sum(1 for i in open_incidents
                             if i.severity.value == "critical"),
    }


def dashboard(events: list[Event], alerts: list[Alert],
              incidents: list[Incident]) -> dict:
    """One-call summary used by the CLI, API facade and reports."""
    return {"generated_at": utcnow().isoformat(),
            "events": event_metrics(events),
            "alerts": alert_metrics(alerts),
            "incidents": incident_metrics(incidents),
            "workload": workload_metrics(incidents)}
