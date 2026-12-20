# User guide

## 1. See it work in one minute

```bash
python3 -m soc_platform demo
```

The demo registers two assets and two threat-intelligence indicators, then
replays a synthetic intrusion: a brute-force burst against the VPN gateway,
a successful login, encoded PowerShell with a known malware hash, privilege
escalation, a 120 MB outbound transfer, and a port scan. Watch the alerts
and the auto-created incident in the output, followed by the executive
report.

## 2. Feed it real events

Events are JSON objects. Field names are flexible — common aliases from
firewalls, identity providers and endpoint agents are mapped automatically.

```json
{"source": "identity", "event_type": "login", "outcome": "failure",
 "src_ip": "203.0.113.77", "username": "admin", "hostname": "vpn-gateway"}
```

Supported input formats for `ingest`: JSON Lines (`--format jsonl`, the
default), a JSON array (`json`), CSV with a header row (`csv`), and
`key=value` log lines (`kv`).

```bash
python3 -m soc_platform --data soc.json ingest events.jsonl
python3 -m soc_platform --data soc.json ingest firewall.csv --format csv
cat auth.log | python3 -m soc_platform --data soc.json ingest - --format kv
```

State persists in the `--data` file between commands.

## 3. Work the queue

```bash
python3 -m soc_platform --data soc.json alerts --severity high
python3 -m soc_platform --data soc.json incidents --status new
python3 -m soc_platform --data soc.json search 203.0.113.77
python3 -m soc_platform --data soc.json dashboard
```

Alerts are sorted by priority (severity, score, asset criticality, age).
Incidents are sorted by severity. Use the library API to acknowledge and
resolve alerts, assign incidents, move them through the lifecycle, and run
playbooks step by step.

## 4. Manage assets and indicators

```bash
python3 -m soc_platform --data soc.json add-asset \
  --name "Payments DB" --hostname pay-db --ip 10.0.0.30 \
  --type database --criticality 5
python3 -m soc_platform --data soc.json add-indicator \
  --type domain --value bad.example.com --confidence 90 \
  --source partner-feed --description "Command and control"
```

Events are enriched with the matching asset automatically, and any event
touching an indicator raises a threat-intelligence alert.

## 5. Report

```bash
python3 -m soc_platform --data soc.json report --kind executive \
  --output weekly-report.md
python3 -m soc_platform --data soc.json report --kind alerts_csv \
  --output alerts.csv
python3 -m soc_platform --data soc.json report --kind json
```

## 6. Tune the platform

Configuration can come from a JSON file, environment variables
(`SOC_ORGANIZATION`, `SOC_DATA_FILE`, `SOC_BRUTE_FORCE_THRESHOLD`, …), or
code. The most useful knobs:

- `brute_force_threshold`, `port_scan_threshold` — detection sensitivity.
- `exfiltration_bytes_threshold` — outbound volume that raises an alert.
- `correlation_window_minutes`, `correlation_min_alerts`,
  `incident_score_threshold` — when alert groups become incidents.
- SLA targets per severity (`sla.targets`, in minutes).
- `max_events_retained` — event retention cap.

## 7. Health and audit

```bash
python3 -m soc_platform --data soc.json health
```

Health output includes record counts and verification of the hash-chained
audit log. If anyone edits history in the state file, verification fails
and names the first broken entry.
