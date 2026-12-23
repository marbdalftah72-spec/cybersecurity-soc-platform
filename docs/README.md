<p align="center">
  <img src="../assets/logo.svg" alt="Cybersecurity SOC Platform logo" width="160">
</p>

<h1 align="center">Cybersecurity SOC Platform — Documentation</h1>

<p align="center">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Standard library only" src="https://img.shields.io/badge/Dependencies-Standard%20library%20only-2c5364">
  <img alt="Tests: 78" src="https://img.shields.io/badge/Tests-78%20passing-34d399">
  <img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-22d3ee">
</p>

A dependency-free Security Operations Center (SOC) toolkit in pure Python:
event ingestion, detection rules, alert correlation, incident playbooks,
threat intelligence, vulnerability scoring, and executive reporting.

## Documentation map

| Guide | What it covers |
| --- | --- |
| [Architecture](architecture.md) | Subsystems, data flow, and design decisions |
| [API reference](api.md) | The `SOCPlatform` facade and its public methods |
| [User guide](user_guide.md) | CLI workflows: ingest, dashboard, alerts, incidents, reports |
| [Detection engineering guide](detection_guide.md) | Writing and tuning detection rules |
| [MITRE ATT&CK coverage](mitre-attack-coverage.md) | Built-in rules mapped to tactics, with a validation checklist |
| [Roadmap](ROADMAP.md) | Planned direction and upcoming work |

## Visual identity

- Project logo: [`assets/logo.svg`](../assets/logo.svg)
- Repository banner / social preview: [`assets/banner.svg`](../assets/banner.svg)
- Usage notes: [`assets/README.md`](../assets/README.md)

## Quick verification

```bash
python3 -m soc_platform demo
python3 -m soc_platform rules
python3 -m unittest discover -s tests -v
```

## Author

Ammar Abdel Fattah (عمار عبد الفتاح) — AI Engineer

## License

MIT — see [`LICENSE`](../LICENSE).
