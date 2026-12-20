"""Reporting: executive Markdown, CSV exports and JSON summaries."""
from __future__ import annotations

import csv
import io
import json
from typing import Any

from .metrics import dashboard
from .models import Alert, Asset, Event, Incident, Vulnerability, utcnow
from .utils import human_bytes
from .vulnerability import VulnerabilityManager


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        cells = [str(c).replace("|", "\\|").replace("\n", " ") for c in row]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def executive_report(organization: str, events: list[Event],
                     alerts: list[Alert], incidents: list[Incident],
                     assets: list[Asset],
                     vulnerabilities: list[Vulnerability]) -> str:
    data = dashboard(events, alerts, incidents)
    vuln_summary = VulnerabilityManager().summary(vulnerabilities)
    open_incidents = sorted(
        [i for i in incidents if i.status.is_open],
        key=lambda i: i.severity.rank, reverse=True)
    top_alerts = sorted(alerts, key=lambda a: a.score, reverse=True)[:10]

    lines = [
        f"# SOC Executive Report — {organization}",
        "",
        f"Generated: {utcnow().isoformat()}",
        "",
        "## Key figures",
        "",
        _table(["Metric", "Value"], [
            ["Events (24h)", data["events"]["last_24h"]],
            ["Outbound volume (24h)",
             human_bytes(data["events"]["bytes_out_total"])],
            ["Alerts total", data["alerts"]["total"]],
            ["Alerts open", data["alerts"]["open"]],
            ["False positive rate (%)",
             data["alerts"]["false_positive_rate"]],
            ["Incidents open", data["incidents"]["open"]],
            ["Incidents closed", data["incidents"]["closed"]],
            ["Mean time to resolve (min)", data["incidents"]["mttr_minutes"]],
            ["SLA compliance (%)",
             data["incidents"]["sla_compliance_percent"]],
            ["Assets tracked", len(assets)],
            ["Vulnerabilities open",
             vuln_summary["by_status"].get("open", 0)
             + vuln_summary["by_status"].get("in_progress", 0)],
            ["Known-exploited vulnerabilities",
             vuln_summary["known_exploited"]],
            ["Overdue vulnerabilities", vuln_summary["overdue"]],
        ]),
        "",
        "## Open incidents",
        "",
    ]
    if open_incidents:
        lines.append(_table(
            ["ID", "Severity", "Status", "Assignee", "Title"],
            [[i.id, i.severity.value, i.status.value, i.assignee or "-",
              i.title] for i in open_incidents]))
    else:
        lines.append("No open incidents.")
    lines += ["", "## Highest scoring alerts", ""]
    if top_alerts:
        lines.append(_table(
            ["ID", "Severity", "Score", "Source IP", "Title"],
            [[a.id, a.severity.value, a.score, a.src_ip or "-", a.title]
             for a in top_alerts]))
    else:
        lines.append("No alerts recorded.")
    lines += ["", "## Alerts by severity", "",
              _table(["Severity", "Count"],
                     [[k, v] for k, v in sorted(
                         data["alerts"]["by_severity"].items())] or [["-", 0]]),
              "", "## Incidents by status", "",
              _table(["Status", "Count"],
                     [[k, v] for k, v in sorted(
                         data["incidents"]["by_status"].items())] or [["-", 0]]),
              ""]
    return "\n".join(lines)


def incident_report(incident: Incident, alerts: list[Alert]) -> str:
    related = [a for a in alerts if a.id in incident.alert_ids]
    lines = [
        f"# Incident {incident.id}: {incident.title}",
        "",
        f"- Severity: {incident.severity.value}",
        f"- Status: {incident.status.value}",
        f"- Assignee: {incident.assignee or 'unassigned'}",
        f"- Created: {incident.created_at.isoformat()}",
        f"- Closed: {incident.closed_at.isoformat() if incident.closed_at else '-'}",
        "",
        "## Description",
        "",
        incident.description or "(none)",
        "",
        "## Related alerts",
        "",
    ]
    if related:
        lines.append(_table(["ID", "Severity", "Rule", "Title"],
                            [[a.id, a.severity.value, a.rule_id, a.title]
                             for a in related]))
    else:
        lines.append("No linked alerts.")
    lines += ["", "## Timeline", ""]
    for entry in incident.timeline:
        lines.append(f"- {entry['at']} — {entry['actor']}: {entry['note']}")
    if incident.resolution:
        lines += ["", "## Resolution", "", incident.resolution]
    lines.append("")
    return "\n".join(lines)


def alerts_csv(alerts: list[Alert]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "created_at", "severity", "status", "rule_id",
                     "score", "src_ip", "hostname", "title"])
    for alert in alerts:
        writer.writerow([alert.id, alert.created_at.isoformat(),
                         alert.severity.value, alert.status.value,
                         alert.rule_id, alert.score, alert.src_ip,
                         alert.hostname, alert.title])
    return buffer.getvalue()


def incidents_csv(incidents: list[Incident]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "created_at", "severity", "status", "assignee",
                     "alert_count", "title"])
    for incident in incidents:
        writer.writerow([incident.id, incident.created_at.isoformat(),
                         incident.severity.value, incident.status.value,
                         incident.assignee, len(incident.alert_ids),
                         incident.title])
    return buffer.getvalue()


def vulnerabilities_csv(vulns: list[Vulnerability]) -> str:
    manager = VulnerabilityManager()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "cve", "cvss", "priority", "status", "asset_id",
                     "known_exploited", "title"])
    for vuln in vulns:
        writer.writerow([vuln.id, vuln.cve, vuln.cvss,
                         manager.priority_score(vuln), vuln.status,
                         vuln.asset_id, vuln.known_exploited, vuln.title])
    return buffer.getvalue()


def json_summary(organization: str, events: list[Event],
                 alerts: list[Alert], incidents: list[Incident]) -> str:
    payload = {"organization": organization, **dashboard(events, alerts,
                                                         incidents)}
    return json.dumps(payload, indent=2, default=str)
