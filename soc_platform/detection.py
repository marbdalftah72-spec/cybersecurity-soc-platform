"""Detection rules and the rule engine.

A rule is a list of conditions over event fields plus metadata (severity,
MITRE-style tactic tag, description). Rules can be defined in code, loaded
from dictionaries (for example a JSON rule pack), and evaluated against
single events or whole batches. Threshold rules count matching events in a
window, which is how brute-force and port-scan detections work.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Iterable

from .models import Alert, Event, Severity
from .validation import ValidationError

OPERATORS = ("eq", "ne", "contains", "startswith", "endswith", "gt", "gte",
             "lt", "lte", "in", "regex", "exists")


@dataclass
class Condition:
    field: str
    operator: str
    value: Any = None

    def __post_init__(self) -> None:
        if self.operator not in OPERATORS:
            raise ValidationError(f"unknown operator: {self.operator!r}")

    def matches(self, event: Event) -> bool:
        actual = getattr(event, self.field, None)
        if actual is None:
            actual = event.raw.get(self.field)
        op, expected = self.operator, self.value
        if op == "exists":
            return actual not in (None, "")
        if actual is None:
            return False
        if op == "eq":
            return _equals(actual, expected)
        if op == "ne":
            return not _equals(actual, expected)
        if op == "contains":
            return str(expected).lower() in str(actual).lower()
        if op == "startswith":
            return str(actual).lower().startswith(str(expected).lower())
        if op == "endswith":
            return str(actual).lower().endswith(str(expected).lower())
        if op in ("gt", "gte", "lt", "lte"):
            try:
                left, right = float(actual), float(expected)
            except (TypeError, ValueError):
                return False
            return {"gt": left > right, "gte": left >= right,
                    "lt": left < right, "lte": left <= right}[op]
        if op == "in":
            return any(_equals(actual, item) for item in expected)
        if op == "regex":
            return re.search(str(expected), str(actual), re.IGNORECASE) is not None
        return False


def _equals(actual: Any, expected: Any) -> bool:
    if isinstance(actual, Severity):
        actual = actual.value
    if isinstance(actual, str) and isinstance(expected, str):
        return actual.lower() == expected.lower()
    return actual == expected


@dataclass
class Rule:
    id: str
    name: str
    severity: Severity
    conditions: list[Condition] = field(default_factory=list)
    description: str = ""
    tactic: str = ""
    technique: str = ""
    threshold: int = 1            # matches required inside the window
    window_minutes: int = 10
    group_by: str = "src_ip"      # field used to bucket threshold counting
    enabled: bool = True
    tags: list[str] = field(default_factory=list)

    def matches(self, event: Event) -> bool:
        return self.enabled and all(c.matches(event) for c in self.conditions)

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "name": self.name, "severity": self.severity.value,
                "description": self.description, "tactic": self.tactic,
                "technique": self.technique, "threshold": self.threshold,
                "window_minutes": self.window_minutes, "group_by": self.group_by,
                "enabled": self.enabled, "tags": list(self.tags),
                "conditions": [{"field": c.field, "operator": c.operator,
                                "value": c.value} for c in self.conditions]}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Rule":
        return cls(
            id=str(data["id"]), name=str(data["name"]),
            severity=Severity.parse(data.get("severity", "medium")),
            conditions=[Condition(**c) for c in data.get("conditions", [])],
            description=str(data.get("description", "")),
            tactic=str(data.get("tactic", "")),
            technique=str(data.get("technique", "")),
            threshold=int(data.get("threshold", 1)),
            window_minutes=int(data.get("window_minutes", 10)),
            group_by=str(data.get("group_by", "src_ip")),
            enabled=bool(data.get("enabled", True)),
            tags=list(data.get("tags", [])),
        )


def builtin_rules(brute_force_threshold: int = 5,
                  port_scan_threshold: int = 10,
                  exfiltration_bytes: int = 50_000_000) -> list[Rule]:
    """The starter detection pack shipped with the platform."""
    return [
        Rule("RULE-001", "Brute force login attempts", Severity.HIGH,
             [Condition("event_type", "in", ["login", "authentication", "logon"]),
              Condition("outcome", "eq", "failure")],
             "Repeated failed logins from one source.",
             tactic="credential_access", technique="T1110",
             threshold=brute_force_threshold, window_minutes=10,
             tags=["identity"]),
        Rule("RULE-002", "Possible port scan", Severity.MEDIUM,
             [Condition("event_type", "in", ["connection", "network", "firewall"]),
              Condition("outcome", "eq", "failure")],
             "Many failed connection attempts from one source.",
             tactic="discovery", technique="T1046",
             threshold=port_scan_threshold, window_minutes=5,
             tags=["network"]),
        Rule("RULE-003", "Malware hash observed", Severity.CRITICAL,
             [Condition("file_hash", "exists")],
             "A file hash was observed; enrich against threat intelligence.",
             tactic="execution", technique="T1204", tags=["malware"]),
        Rule("RULE-004", "Privilege escalation", Severity.CRITICAL,
             [Condition("event_type", "in",
                        ["privilege_escalation", "sudo", "role_change"]),
              Condition("outcome", "eq", "success")],
             "Privileges were elevated successfully.",
             tactic="privilege_escalation", technique="T1068", tags=["identity"]),
        Rule("RULE-005", "Large outbound transfer", Severity.HIGH,
             [Condition("bytes_out", "gte", exfiltration_bytes)],
             "Outbound volume exceeds the exfiltration threshold.",
             tactic="exfiltration", technique="T1048", tags=["network", "dlp"]),
        Rule("RULE-006", "Suspicious process", Severity.HIGH,
             [Condition("process", "regex",
                        r"(mimikatz|psexec|cobalt|rundll32.*http|powershell.*-enc)")],
             "A process name matches known attacker tooling patterns.",
             tactic="execution", technique="T1059", tags=["endpoint"]),
        Rule("RULE-007", "Account created", Severity.MEDIUM,
             [Condition("event_type", "eq", "account_created")],
             "A new account was created; verify it was authorized.",
             tactic="persistence", technique="T1136", tags=["identity"]),
        Rule("RULE-008", "Security tooling disabled", Severity.CRITICAL,
             [Condition("event_type", "in",
                        ["av_disabled", "edr_disabled", "logging_disabled"])],
             "Defensive tooling was turned off.",
             tactic="defense_evasion", technique="T1562", tags=["endpoint"]),
        Rule("RULE-009", "Impossible travel login", Severity.HIGH,
             [Condition("event_type", "eq", "impossible_travel")],
             "Logins from distant locations in an impossible timeframe.",
             tactic="initial_access", technique="T1078", tags=["identity"]),
        Rule("RULE-010", "DNS tunneling pattern", Severity.MEDIUM,
             [Condition("event_type", "eq", "dns_query"),
              Condition("domain", "regex", r"^[a-z0-9]{30,}\.")],
             "Very long DNS labels can indicate tunneling.",
             tactic="command_and_control", technique="T1071", tags=["network"]),
    ]


class DetectionEngine:
    def __init__(self, rules: Iterable[Rule] | None = None) -> None:
        self.rules: dict[str, Rule] = {}
        for rule in rules or []:
            self.add_rule(rule)

    def add_rule(self, rule: Rule) -> Rule:
        if rule.id in self.rules:
            raise ValidationError(f"duplicate rule id: {rule.id}")
        self.rules[rule.id] = rule
        return rule

    def remove_rule(self, rule_id: str) -> bool:
        return self.rules.pop(rule_id, None) is not None

    def set_enabled(self, rule_id: str, enabled: bool) -> Rule:
        rule = self.rules[rule_id]
        rule.enabled = enabled
        return rule

    def load_rule_pack(self, rows: Iterable[dict[str, Any]]) -> int:
        count = 0
        for row in rows:
            self.add_rule(Rule.from_dict(row))
            count += 1
        return count

    def _make_alert(self, rule: Rule, events: list[Event]) -> Alert:
        first = events[0]
        score = float(rule.severity.weight) + min(30, 5 * (len(events) - 1))
        return Alert(
            title=rule.name, severity=rule.severity, rule_id=rule.id,
            event_ids=[e.id for e in events], src_ip=first.src_ip,
            asset_id=first.asset_id, hostname=first.hostname,
            description=rule.description or rule.name, score=score,
            tags=list(rule.tags) + ([rule.tactic] if rule.tactic else []),
            created_at=max(e.timestamp for e in events),
        )

    def evaluate(self, event: Event) -> list[Alert]:
        """Evaluate single-event (threshold == 1) rules against one event."""
        return [self._make_alert(rule, [event]) for rule in self.rules.values()
                if rule.threshold <= 1 and rule.matches(event)]

    def evaluate_batch(self, events: Iterable[Event]) -> list[Alert]:
        """Evaluate all rules, applying windowed thresholds for counting rules."""
        events = sorted(events, key=lambda e: e.timestamp)
        alerts: list[Alert] = []
        for rule in self.rules.values():
            matching = [e for e in events if rule.matches(e)]
            if rule.threshold <= 1:
                alerts.extend(self._make_alert(rule, [e]) for e in matching)
                continue
            buckets: dict[str, list[Event]] = {}
            for event in matching:
                key = str(getattr(event, rule.group_by, "") or "unknown")
                buckets.setdefault(key, []).append(event)
            window = timedelta(minutes=rule.window_minutes)
            for bucket in buckets.values():
                start = 0
                while start < len(bucket):
                    group = [e for e in bucket[start:]
                             if e.timestamp - bucket[start].timestamp <= window]
                    if len(group) >= rule.threshold:
                        alerts.append(self._make_alert(rule, group))
                        start += len(group)  # one alert per burst
                    else:
                        start += 1
        return alerts

    def coverage(self) -> dict[str, Any]:
        tactics = sorted({r.tactic for r in self.rules.values() if r.tactic})
        return {"rules": len(self.rules),
                "enabled": sum(1 for r in self.rules.values() if r.enabled),
                "tactics": tactics, "tactic_count": len(tactics)}
