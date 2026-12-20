"""Incident lifecycle management with SLA tracking."""
from __future__ import annotations

from datetime import datetime, timedelta

from .config import SLAConfig
from .models import Incident, IncidentStatus, Severity, utcnow
from .validation import ValidationError, validate_non_empty

# Allowed forward transitions; closing is reachable from any open state.
TRANSITIONS: dict[IncidentStatus, set[IncidentStatus]] = {
    IncidentStatus.NEW: {IncidentStatus.TRIAGED, IncidentStatus.INVESTIGATING,
                         IncidentStatus.CLOSED},
    IncidentStatus.TRIAGED: {IncidentStatus.INVESTIGATING,
                             IncidentStatus.CONTAINED, IncidentStatus.CLOSED},
    IncidentStatus.INVESTIGATING: {IncidentStatus.CONTAINED,
                                   IncidentStatus.ERADICATED,
                                   IncidentStatus.CLOSED},
    IncidentStatus.CONTAINED: {IncidentStatus.ERADICATED,
                               IncidentStatus.RECOVERED, IncidentStatus.CLOSED},
    IncidentStatus.ERADICATED: {IncidentStatus.RECOVERED, IncidentStatus.CLOSED},
    IncidentStatus.RECOVERED: {IncidentStatus.CLOSED,
                               IncidentStatus.INVESTIGATING},
    IncidentStatus.CLOSED: set(),
}


class IncidentManager:
    def __init__(self, sla: SLAConfig | None = None) -> None:
        self.sla = sla or SLAConfig()

    def create(self, title: str, severity: Severity, description: str = "",
               alert_ids: list[str] | None = None,
               asset_ids: list[str] | None = None,
               assignee: str = "", actor: str = "system") -> Incident:
        incident = Incident(
            title=validate_non_empty(title, "title", 300), severity=severity,
            description=description, alert_ids=list(alert_ids or []),
            asset_ids=list(asset_ids or []), assignee=assignee)
        incident.add_timeline(actor, f"Incident created with severity {severity.value}")
        return incident

    def transition(self, incident: Incident, new_status: IncidentStatus,
                   actor: str, note: str = "",
                   resolution: str = "") -> Incident:
        if new_status not in TRANSITIONS[incident.status]:
            raise ValidationError(
                f"cannot move incident from {incident.status.value} "
                f"to {new_status.value}")
        if new_status is IncidentStatus.CLOSED:
            final_resolution = resolution or incident.resolution
            if not final_resolution.strip():
                raise ValidationError("closing an incident requires a resolution")
            incident.resolution = final_resolution
            incident.closed_at = utcnow()
        incident.status = new_status
        incident.add_timeline(actor, note or f"Status changed to {new_status.value}")
        return incident

    def assign(self, incident: Incident, assignee: str, actor: str) -> Incident:
        if not incident.status.is_open:
            raise ValidationError("cannot assign a closed incident")
        incident.assignee = validate_non_empty(assignee, "assignee", 100)
        incident.add_timeline(actor, f"Assigned to {incident.assignee}")
        return incident

    def escalate(self, incident: Incident, actor: str, reason: str = "") -> Incident:
        order = [Severity.INFO, Severity.LOW, Severity.MEDIUM,
                 Severity.HIGH, Severity.CRITICAL]
        index = order.index(incident.severity)
        if index == len(order) - 1:
            raise ValidationError("incident is already at critical severity")
        incident.severity = order[index + 1]
        incident.add_timeline(actor, reason or
                              f"Escalated to {incident.severity.value}")
        return incident

    def add_note(self, incident: Incident, actor: str, note: str) -> Incident:
        incident.add_timeline(actor, validate_non_empty(note, "note", 2000))
        return incident

    def link_alert(self, incident: Incident, alert_id: str) -> Incident:
        if alert_id not in incident.alert_ids:
            incident.alert_ids.append(alert_id)
            incident.updated_at = utcnow()
        return incident

    def sla_due(self, incident: Incident) -> datetime:
        minutes = self.sla.target_minutes(incident.severity.value)
        return incident.created_at + timedelta(minutes=minutes)

    def sla_state(self, incident: Incident,
                  at: datetime | None = None) -> dict:
        at = at or utcnow()
        due = self.sla_due(incident)
        reference = incident.closed_at or at
        breached = reference > due
        remaining = (due - at).total_seconds() / 60
        return {"due": due.isoformat(), "breached": breached,
                "minutes_remaining": round(remaining, 1),
                "target_minutes": self.sla.target_minutes(incident.severity.value)}

    def age_minutes(self, incident: Incident,
                    at: datetime | None = None) -> float:
        end = incident.closed_at or at or utcnow()
        return round((end - incident.created_at).total_seconds() / 60, 2)
