# Cybersecurity SOC Platform

A dependency-free Security Operations Center (SOC) toolkit written
in pure Python (standard library only). It ingests security events from many
log sources, normalizes them, runs a detection-rule engine, enriches them
with threat intelligence, correlates alerts into incidents, tracks assets
and vulnerabilities, guides responders with playbooks, and produces
executive reports — all behind a clean API-like facade and a CLI.

No installation, no third-party packages, no external services. If you have
Python 3.10+, you can run it.

## Quick start

```bash
# Run the built-in synthetic attack scenario (brute force, malware,
# privilege escalation, exfiltration, port scan)
python3 -m soc_platform demo

# List the detection rules
python3 -m soc_platform rules

# Ingest your own events (JSON Lines) and persist state
python3 -m soc_platform --data soc.json ingest examples/events.jsonl

# Operational dashboard and executive report
python3 -m soc_platform --data soc.json dashboard
python3 -m soc_platform --data soc.json report --kind executive
python3 -m soc_platform --data soc.json alerts --severity high
python3 -m soc_platform --data soc.json incidents
python3 -m soc_platform --data soc.json search 203.0.113.77
python3 -m soc_platform health
```

## Use it as a library

```python
from soc_platform import SOCPlatform, SOCConfig

soc = SOCPlatform(SOCConfig(organization="Example Organization"))

soc.add_asset(name="VPN Gateway", hostname="vpn-gateway",
              ip_address="10.0.0.10", criticality=5, internet_facing=True)
soc.add_indicator("ip", "203.0.113.77", confidence=95,
                  description="Known credential-stuffing source")

result = soc.ingest_batch([
    {"source": "identity", "event_type": "login", "outcome": "failure",
     "src_ip": "203.0.113.77", "username": "admin"} for _ in range(6)
])
print(len(result["alerts"]), "alerts")
print(soc.dashboard()["incidents"])
print(soc.report("executive"))
soc.save("soc.json")
```

See [examples/quickstart.py](examples/quickstart.py) for a fuller walkthrough
and [docs/api.md](docs/api.md) for the API reference.

## Subsystems

| Subsystem | Module | What it does |
| --- | --- | --- |
| Domain models | `models.py` | Events, alerts, incidents, assets, IOCs, vulnerabilities, playbooks, users |
| Validation | `validation.py` | Strict IP / hostname / hash / CVE / URL / indicator validation |
| Configuration | `config.py` | Thresholds, correlation windows, SLA targets, env overrides |
| Ingestion | `events.py` | Field-alias normalization, JSON / JSONL / CSV / key=value parsing, dedupe |
| Detection | `detection.py` | Rule engine with operators, windowed thresholds, 10 built-in rules mapped to tactics |
| Correlation | `correlation.py` | Groups related alerts, scores groups, risk scoring |
| Alerts | `alerts.py` | Triage lifecycle, suppressions, deduplication, priority queue |
| Incidents | `incidents.py` | Lifecycle state machine, assignment, escalation, SLA tracking |
| Assets | `assets.py` | Inventory, lookup, exposure scoring, stale detection |
| Threat intel | `threat_intel.py` | IOC store, event matching (incl. parent domains), feed import, expiry |
| Vulnerabilities | `vulnerability.py` | CVSS vector parsing/scoring, exploit-aware prioritization, remediation SLAs |
| Playbooks | `playbooks.py` | Response checklists, recommendations, tracked executions |
| Auth | `auth.py` | PBKDF2 password hashing, roles/permissions, hashed session tokens |
| Audit | `audit.py` | Tamper-evident SHA-256 hash-chained audit log |
| Metrics | `metrics.py` | Volumes, MTTR, SLA compliance, false-positive rate, workload |
| Reporting | `reporting.py` | Executive Markdown, incident reports, CSV and JSON exports |
| Persistence | `storage.py` | In-memory store with atomic JSON snapshot save/load |
| API facade | `api.py` | `SOCPlatform` — one object wiring everything together |
| CLI | `cli.py` | `demo`, `ingest`, `dashboard`, `report`, `alerts`, `incidents`, `rules`, `search`, … |

## Detection pack

The built-in rules cover brute-force logins, port scans, malware hashes,
privilege escalation, large outbound transfers (exfiltration), suspicious
processes, account creation, disabled security tooling, impossible travel,
and DNS tunneling patterns. Threshold rules count matching events per source
inside a time window; custom rules can be added as dictionaries:

```python
soc.add_rule({
    "id": "CUSTOM-1", "name": "Root login", "severity": "high",
    "conditions": [
        {"field": "username", "operator": "eq", "value": "root"},
        {"field": "outcome", "operator": "eq", "value": "success"},
    ],
})
```

## How an attack flows through the toolkit

1. Raw records are normalized into canonical events and enriched with the
   matching asset.
2. Detection rules and threat-intelligence matching raise alerts;
   duplicates and suppressed alerts are filtered out.
3. Correlation groups related alerts; groups scoring above the configured
   threshold automatically become incidents.
4. Analysts triage alerts, work incidents through the lifecycle, and follow
   recommended playbooks; every action lands in the hash-chained audit log.
5. Dashboards and reports summarize volumes, MTTR, SLA compliance and risk.

## Project layout

```text
soc_platform/   source package (22 modules)
tests/          unittest suite (78 tests)
docs/           architecture, API reference, user guide, detection guide
examples/       quickstart script and sample event files
```

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

## Documentation

- [Architecture](docs/architecture.md)
- [API reference](docs/api.md)
- [User guide](docs/user_guide.md)
- [Detection engineering guide](docs/detection_guide.md)

## Author

Ammar Abdel Fattah (عمار عبد الفتاح) — AI Engineer

## License

MIT — see [LICENSE](LICENSE).


---

## 🖼️ Project Snapshot

![Cybersecurity SOC cover](https://capsule-render.vercel.app/api?type=waving&color=0:0f2027,50:203a43,100:2c5364&height=160&section=header&text=Cybersecurity%20SOC&fontSize=38&fontColor=ffffff&animation=fadeIn)

![Cybersecurity SOC repository card](https://github-readme-stats.vercel.app/api/pin/?username=marbdalftah72-spec&repo=cybersecurity-soc-platform&theme=tokyonight&hide_border=true)

[🌐 Portfolio](https://marbdalftah72-spec.github.io/portfolio/) · [🐙 GitHub Profile](https://github.com/marbdalftah72-spec)
