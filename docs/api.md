# API reference

The public entry point is `SOCPlatform`. All list endpoints return
paginated dictionaries: `{"items": [...], "page": n, "per_page": n,
"total": n, "pages": n}`.

## Construction

```python
from soc_platform import SOCPlatform, SOCConfig

soc = SOCPlatform()                                  # defaults
soc = SOCPlatform(SOCConfig(organization="Acme",
                            brute_force_threshold=8,
                            correlation_window_minutes=30))
soc = SOCPlatform(SOCConfig.from_env())              # SOC_* env vars
soc = SOCPlatform(SOCConfig.from_file("config.json"))
```

## Ingestion

| Method | Description |
| --- | --- |
| `ingest_event(raw, actor="system")` | Normalize one record, run instant rules + intel matching. Returns `{"event": ..., "alerts": [...]}`. |
| `ingest_batch(records, actor="system")` | Normalize many records (errors collected, not raised), run all rules including thresholds, correlate, auto-create incidents. |

Accepted raw fields include many aliases (`source_ip`, `user`, `result`,
`dport`, `@timestamp`, …); see `events.ALIASES`.

## Assets and threat intelligence

| Method | Description |
| --- | --- |
| `add_asset(name=..., hostname=..., ip_address=..., criticality=1..5, internet_facing=...)` | Register an asset. |
| `list_assets(query="")` | List or search assets. |
| `add_indicator(type, value, confidence=80, source=..., ttl_days=...)` | Add an IOC (`ip`, `domain`, `hash`, `url`, `email`). |
| `import_indicators(rows)` | Bulk-import feed rows; returns `{"added": n, "skipped": n}`. |

## Alerts and incidents

| Method | Description |
| --- | --- |
| `list_alerts(severity="", status="", query="", page=1, per_page=50)` | Priority-sorted alerts. |
| `triage_alert(alert_id, action, actor)` | `acknowledge`, `resolve`, `false_positive`, `suppress`. |
| `create_incident(title, severity, description=..., assignee=...)` | Open an incident manually. |
| `transition_incident(id, status, actor, note="", resolution="")` | Move through the lifecycle; closing requires a resolution. |
| `assign_incident(id, assignee, actor)` | Assign an owner. |
| `list_incidents(status="", severity="", page=1, per_page=50)` | Severity-sorted incidents. |
| `correlate_and_create(actor="system")` | Run correlation now; returns created incidents. |

Incident lifecycle: `new -> triaged -> investigating -> contained ->
eradicated -> recovered -> closed` (closing is allowed from any open state).

## Vulnerabilities and playbooks

| Method | Description |
| --- | --- |
| `add_vulnerability(title=..., asset_id=..., cve=..., cvss=..., exploit_probability=..., known_exploited=...)` | Record a finding. |
| `prioritized_vulnerabilities()` | Open findings sorted by priority score, with overdue flags. |
| `recommend_playbooks(incident_id)` | Playbooks matching the incident. |
| `run_playbook(playbook_id, incident_id, actor)` | Start a tracked execution. |
| `complete_playbook_step(run_id, step_index, actor, note="")` | Mark a step done; returns progress. |

## Rules, users, search, reporting

| Method | Description |
| --- | --- |
| `add_rule(rule_dict)` / `list_rules()` | Manage detection rules. |
| `register_user(username, password, role="analyst", email="")` | Roles: `viewer`, `analyst`, `responder`, `admin`. |
| `login(username, password)` | Returns `{"token": ..., "user": {...}}`. |
| `search(query)` | Search assets, alerts, incidents and indicators. |
| `dashboard()` | Metrics bundle: events, alerts, incidents, workload, coverage, intel, vulnerabilities, assets. |
| `report(kind, incident_id="")` | `executive`, `incident`, `alerts_csv`, `incidents_csv`, `vulnerabilities_csv`, `json`. |
| `health()` | Status, counts, audit-chain verification, enabled rules. |
| `save(path=None)` / `load(path=None)` | Atomic JSON snapshot persistence. |

## Errors

Invalid input raises `soc_platform.ValidationError` (a `ValueError`
subclass) with a human-readable message. Batch ingestion is the exception:
per-record errors are returned in the `errors` list.
