"""The API-like facade: one object that wires every subsystem together.

``SOCPlatform`` is the public entry point for embedding the platform in
another program or exposing it behind an HTTP layer later. Every mutating
operation writes a hash-chained audit entry.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable

from .alerts import AlertManager
from .assets import AssetManager
from .audit import AuditLog
from .auth import AuthService, require_permission
from .config import SOCConfig
from .correlation import correlate
from .detection import DetectionEngine, Rule, builtin_rules
from .events import normalize_batch, normalize_event
from .incidents import IncidentManager
from .metrics import dashboard as build_dashboard
from .models import (Alert, Asset, Event, Incident, IncidentStatus,
                     Indicator, Severity, User, Vulnerability)
from .playbooks import PlaybookEngine, builtin_playbooks
from .reporting import (alerts_csv, executive_report, incident_report,
                        incidents_csv, json_summary, vulnerabilities_csv)
from .storage import Store
from .threat_intel import ThreatIntel
from .utils import paginate
from .validation import ValidationError
from .vulnerability import VulnerabilityManager


class SOCPlatform:
    def __init__(self, config: SOCConfig | None = None) -> None:
        self.config = (config or SOCConfig()).validate()
        self.store = Store()
        self.engine = DetectionEngine(builtin_rules(
            brute_force_threshold=self.config.brute_force_threshold,
            port_scan_threshold=self.config.port_scan_threshold,
            exfiltration_bytes=self.config.exfiltration_bytes_threshold))
        self.alerts_mgr = AlertManager(self.config.dedupe_window_minutes)
        self.incidents_mgr = IncidentManager(self.config.sla)
        self.assets_mgr = AssetManager()
        self.intel = ThreatIntel()
        self.vulns_mgr = VulnerabilityManager()
        self.playbooks = PlaybookEngine(builtin_playbooks())
        for playbook in self.playbooks.playbooks.values():
            self.store.add("playbooks", playbook)
        self.auth = AuthService()
        self.audit = AuditLog()

    # -- audit -----------------------------------------------------------
    def _audit(self, actor: str, action: str, target: str = "",
               details: dict[str, Any] | None = None) -> None:
        self.audit.record(actor, action, target, details)
        self.store.audit_entries = self.audit.entries

    # -- users -------------------------------------------------------------
    def register_user(self, username: str, password: str,
                      role: str = "analyst", email: str = "",
                      actor: str = "system") -> User:
        user = self.auth.register(username, password, role, email)
        self.store.add("users", user)
        self._audit(actor, "user.register", user.id,
                    {"username": username, "role": role})
        return user

    def login(self, username: str, password: str) -> dict[str, Any]:
        user = self.auth.authenticate(username, password)
        token = self.auth.create_session(user)
        self._audit(username, "user.login", user.id)
        return {"token": token, "user": user.public_dict()}

    # -- assets ------------------------------------------------------------
    def add_asset(self, actor: str = "system", **fields: Any) -> Asset:
        asset = self.assets_mgr.create(**fields)
        self.store.add("assets", asset)
        self._audit(actor, "asset.create", asset.id, {"name": asset.name})
        return asset

    def list_assets(self, query: str = "") -> list[Asset]:
        assets = self.store.all("assets")
        return self.assets_mgr.search(assets, query) if query else assets

    # -- threat intelligence -------------------------------------------------
    def add_indicator(self, indicator_type: str, value: str,
                      actor: str = "system", **fields: Any) -> Indicator:
        indicator = self.intel.add(indicator_type, value, **fields)
        self.store.add("indicators", indicator)
        self._audit(actor, "indicator.add", indicator.id,
                    {"type": indicator_type, "value": indicator.value})
        return indicator

    def import_indicators(self, rows: Iterable[dict[str, Any]],
                          actor: str = "system") -> dict[str, int]:
        result = self.intel.import_feed(rows)
        for indicator in self.intel.indicators.values():
            self.store.add("indicators", indicator)
        self._audit(actor, "indicator.import", "", result)
        return result

    # -- ingestion & detection ------------------------------------------------
    def _enrich(self, event: Event) -> Event:
        if not event.asset_id:
            asset = (self.assets_mgr.find_by_ip(self.store.all("assets"),
                                                event.dst_ip)
                     or self.assets_mgr.find_by_ip(self.store.all("assets"),
                                                   event.src_ip)
                     or self.assets_mgr.find_by_hostname(
                         self.store.all("assets"), event.hostname))
            if asset is not None:
                event.asset_id = asset.id
                event.hostname = event.hostname or asset.hostname
        return event

    def _store_alerts(self, alerts: list[Alert]) -> list[Alert]:
        stored: list[Alert] = []
        existing = self.store.all("alerts")
        for alert in alerts:
            if self.alerts_mgr.is_suppressed(alert):
                alert.status = alert.status.SUPPRESSED
            if self.alerts_mgr.is_duplicate(alert, existing + stored):
                continue
            self.store.add("alerts", alert)
            stored.append(alert)
        return stored

    def _intel_alerts(self, events: list[Event]) -> list[Alert]:
        alerts: list[Alert] = []
        for event in events:
            for indicator in self.intel.match_event(event):
                alerts.append(Alert(
                    title=f"Threat intelligence match: "
                          f"{indicator.indicator_type} {indicator.value}",
                    severity=indicator.severity, rule_id="INTEL-001",
                    event_ids=[event.id], src_ip=event.src_ip,
                    asset_id=event.asset_id, hostname=event.hostname,
                    description=indicator.description
                    or f"Matched {indicator.source} indicator",
                    score=float(indicator.severity.weight)
                    + indicator.confidence * 0.3,
                    tags=["threat_intel", indicator.indicator_type],
                    created_at=event.timestamp))
        return alerts

    def ingest_event(self, raw: dict[str, Any],
                     actor: str = "system") -> dict[str, Any]:
        event = self._enrich(normalize_event(raw))
        self.store.add("events", event)
        alerts = self._store_alerts(
            self.engine.evaluate(event) + self._intel_alerts([event]))
        self._audit(actor, "event.ingest", event.id,
                    {"alerts": len(alerts)})
        return {"event": event.to_dict(),
                "alerts": [a.to_dict() for a in alerts]}

    def ingest_batch(self, records: Iterable[dict[str, Any]],
                     actor: str = "system") -> dict[str, Any]:
        events, errors = normalize_batch(records)
        for event in events:
            self._enrich(event)
            self.store.add("events", event)
        alerts = self._store_alerts(
            self.engine.evaluate_batch(events) + self._intel_alerts(events))
        pruned = self.store.prune_events(self.config.max_events_retained)
        incidents = self.correlate_and_create(actor=actor) \
            if self.config.auto_create_incidents else []
        self._audit(actor, "event.ingest_batch", "",
                    {"events": len(events), "alerts": len(alerts),
                     "errors": len(errors), "pruned": pruned})
        return {"events_ingested": len(events), "errors": errors,
                "alerts": [a.to_dict() for a in alerts],
                "incidents_created": [i.to_dict() for i in incidents]}

    # -- correlation & incidents ------------------------------------------------
    def correlate_and_create(self, actor: str = "system") -> list[Incident]:
        groups = correlate(self.store.all("alerts"),
                           self.config.correlation_window_minutes,
                           self.config.correlation_min_alerts)
        already_linked = {alert_id for incident in self.store.all("incidents")
                          for alert_id in incident.alert_ids}
        created: list[Incident] = []
        for group in groups:
            if group.score < self.config.incident_score_threshold:
                continue
            fresh = [a for a in group.alerts if a.id not in already_linked]
            if len(fresh) < self.config.correlation_min_alerts:
                continue
            titles = ", ".join(sorted({a.title for a in fresh}))
            incident = self.incidents_mgr.create(
                title=f"Correlated activity from {group.key}",
                severity=group.severity,
                description=f"{len(fresh)} correlated alerts "
                            f"(score {group.score:.0f}): {titles}",
                alert_ids=[a.id for a in fresh],
                asset_ids=group.asset_ids, actor=actor)
            self.store.add("incidents", incident)
            created.append(incident)
            self._audit(actor, "incident.create", incident.id,
                        {"score": group.score, "alerts": len(fresh)})
        return created

    def create_incident(self, title: str, severity: str | Severity,
                        actor: str = "system", **fields: Any) -> Incident:
        incident = self.incidents_mgr.create(
            title, Severity.parse(severity), actor=actor, **fields)
        self.store.add("incidents", incident)
        self._audit(actor, "incident.create", incident.id, {"title": title})
        return incident

    def _get_incident(self, incident_id: str) -> Incident:
        incident = self.store.get("incidents", incident_id)
        if incident is None:
            raise ValidationError(f"unknown incident: {incident_id}")
        return incident

    def transition_incident(self, incident_id: str, status: str,
                            actor: str, note: str = "",
                            resolution: str = "") -> Incident:
        incident = self._get_incident(incident_id)
        self.incidents_mgr.transition(incident, IncidentStatus(status),
                                      actor, note, resolution)
        self._audit(actor, "incident.transition", incident_id,
                    {"status": status})
        return incident

    def assign_incident(self, incident_id: str, assignee: str,
                        actor: str) -> Incident:
        incident = self.incidents_mgr.assign(
            self._get_incident(incident_id), assignee, actor)
        self._audit(actor, "incident.assign", incident_id,
                    {"assignee": assignee})
        return incident

    def list_incidents(self, status: str = "", severity: str = "",
                       page: int = 1, per_page: int = 50) -> dict[str, Any]:
        incidents = self.store.all("incidents")
        if status:
            incidents = [i for i in incidents if i.status.value == status]
        if severity:
            incidents = [i for i in incidents
                         if i.severity is Severity.parse(severity)]
        incidents.sort(key=lambda i: (i.severity.rank, i.created_at),
                       reverse=True)
        result = paginate(incidents, page, per_page)
        result["items"] = [i.to_dict() for i in result["items"]]
        return result

    # -- alerts ------------------------------------------------------------------
    def list_alerts(self, severity: str = "", status: str = "",
                    query: str = "", page: int = 1,
                    per_page: int = 50) -> dict[str, Any]:
        from .models import AlertStatus
        alerts = self.alerts_mgr.filter_alerts(
            self.store.all("alerts"),
            severity=Severity.parse(severity) if severity else None,
            status=AlertStatus(status) if status else None, query=query)
        alerts = self.alerts_mgr.sort_by_priority(alerts)
        result = paginate(alerts, page, per_page)
        result["items"] = [a.to_dict() for a in result["items"]]
        return result

    def triage_alert(self, alert_id: str, action: str,
                     actor: str) -> Alert:
        alert = self.store.get("alerts", alert_id)
        if alert is None:
            raise ValidationError(f"unknown alert: {alert_id}")
        if action == "acknowledge":
            self.alerts_mgr.acknowledge(alert)
        elif action == "resolve":
            self.alerts_mgr.resolve(alert)
        elif action == "false_positive":
            self.alerts_mgr.resolve(alert, false_positive=True)
        elif action == "suppress":
            self.alerts_mgr.suppress(alert)
        else:
            raise ValidationError(f"unknown triage action: {action!r}")
        self._audit(actor, f"alert.{action}", alert_id)
        return alert

    # -- vulnerabilities ------------------------------------------------------------
    def add_vulnerability(self, actor: str = "system",
                          **fields: Any) -> Vulnerability:
        vuln = self.vulns_mgr.create(**fields)
        self.store.add("vulnerabilities", vuln)
        self._audit(actor, "vulnerability.create", vuln.id,
                    {"cve": vuln.cve, "cvss": vuln.cvss})
        return vuln

    def prioritized_vulnerabilities(self) -> list[dict[str, Any]]:
        assets = {a.id: a for a in self.store.all("assets")}
        rows = []
        for vuln in self.vulns_mgr.prioritize(
                self.store.all("vulnerabilities")):
            asset = assets.get(vuln.asset_id)
            row = vuln.to_dict()
            row["priority"] = self.vulns_mgr.priority_score(
                vuln, asset.criticality if asset else 3,
                asset.internet_facing if asset else False)
            row["overdue"] = self.vulns_mgr.is_overdue(vuln)
            rows.append(row)
        return rows

    # -- playbooks ---------------------------------------------------------------------
    def recommend_playbooks(self, incident_id: str) -> list[dict[str, Any]]:
        incident = self._get_incident(incident_id)
        return [p.to_dict() for p in self.playbooks.recommend(incident)]

    def run_playbook(self, playbook_id: str, incident_id: str,
                     actor: str) -> dict[str, Any]:
        self._get_incident(incident_id)
        run = self.playbooks.start(playbook_id, incident_id, actor)
        self._audit(actor, "playbook.start", run.id,
                    {"playbook": playbook_id, "incident": incident_id})
        return self.playbooks.run_status(run.id)

    def complete_playbook_step(self, run_id: str, step_index: int,
                               actor: str, note: str = "") -> dict[str, Any]:
        self.playbooks.complete_step(run_id, step_index, actor, note)
        self._audit(actor, "playbook.step", run_id, {"step": step_index})
        return self.playbooks.run_status(run_id)

    # -- rules ----------------------------------------------------------------------------
    def add_rule(self, rule_data: dict[str, Any],
                 actor: str = "system") -> Rule:
        rule = self.engine.add_rule(Rule.from_dict(rule_data))
        self._audit(actor, "rule.create", rule.id, {"name": rule.name})
        return rule

    def list_rules(self) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self.engine.rules.values()]

    # -- search, dashboard, reports ----------------------------------------------------------
    def search(self, query: str) -> dict[str, Any]:
        needle = query.lower()
        return {
            "assets": [a.to_dict() for a in self.list_assets(query)],
            "alerts": [a.to_dict() for a in self.alerts_mgr.filter_alerts(
                self.store.all("alerts"), query=query)],
            "incidents": [i.to_dict() for i in self.store.all("incidents")
                          if needle in i.title.lower()
                          or needle in i.description.lower()],
            "indicators": [i.to_dict()
                           for i in self.store.all("indicators")
                           if needle in i.value.lower()],
        }

    def dashboard(self) -> dict[str, Any]:
        data = build_dashboard(self.store.all("events"),
                               self.store.all("alerts"),
                               self.store.all("incidents"))
        data["organization"] = self.config.organization
        data["counts"] = self.store.counts()
        data["detection_coverage"] = self.engine.coverage()
        data["threat_intel"] = self.intel.summary()
        data["vulnerabilities"] = self.vulns_mgr.summary(
            self.store.all("vulnerabilities"))
        data["assets"] = self.assets_mgr.inventory_summary(
            self.store.all("assets"))
        return data

    def report(self, kind: str = "executive",
               incident_id: str = "") -> str:
        if kind == "executive":
            return executive_report(
                self.config.organization, self.store.all("events"),
                self.store.all("alerts"), self.store.all("incidents"),
                self.store.all("assets"),
                self.store.all("vulnerabilities"))
        if kind == "incident":
            return incident_report(self._get_incident(incident_id),
                                   self.store.all("alerts"))
        if kind == "alerts_csv":
            return alerts_csv(self.store.all("alerts"))
        if kind == "incidents_csv":
            return incidents_csv(self.store.all("incidents"))
        if kind == "vulnerabilities_csv":
            return vulnerabilities_csv(self.store.all("vulnerabilities"))
        if kind == "json":
            return json_summary(self.config.organization,
                                self.store.all("events"),
                                self.store.all("alerts"),
                                self.store.all("incidents"))
        raise ValidationError(f"unknown report kind: {kind!r}")

    def health(self) -> dict[str, Any]:
        return {"status": "ok", "organization": self.config.organization,
                "counts": self.store.counts(),
                "audit_chain": self.audit.verify(),
                "rules_enabled": self.engine.coverage()["enabled"]}

    # -- persistence ----------------------------------------------------------------------------
    def save(self, path: str | Path | None = None) -> Path:
        self.store.audit_entries = self.audit.entries
        return self.store.save(path or self.config.data_file)

    def load(self, path: str | Path | None = None) -> bool:
        loaded = self.store.load(path or self.config.data_file)
        if loaded:
            self.audit = AuditLog(self.store.audit_entries)
            self.intel.sync_from(self.store.all("indicators"))
            self.auth.sync_from(self.store.all("users"))
            self.playbooks.playbooks = {
                p.id: p for p in self.store.all("playbooks")}
        return loaded

    def require(self, user: User, permission: str) -> None:
        require_permission(user, permission)
