# MITRE ATT&CK Coverage Guide

This guide explains how to map detections in this dependency-free Python
Security Operations Center toolkit to MITRE ATT&CK tactics and techniques,
how to record coverage honestly, and how to validate every mapping before
it is claimed in a report.

## Honest scope

- This is a local, standard-library-only toolkit for learning, prototyping,
  and deterministic alert triage over supplied events.
- A mapping in this guide means a detection rule is *designed* to surface
  behaviour associated with a technique. It is not a claim of production
  SIEM coverage, and it is not validated against live enterprise telemetry
  unless a test in this repository proves it.
- Synthetic or example events prove the pipeline logic only. They do not
  prove detection rates on real networks.

## Coverage record format

Record one row per detection rule. Keep the evidence column concrete:
a test name, an example event file, or a runbook reference.

| Field | Meaning |
|---|---|
| Rule ID | Stable identifier used by the detection engine |
| Rule name | Human-readable behaviour, not a tool name |
| Tactic | ATT&CK tactic, for example Credential Access |
| Technique | ATT&CK technique ID and name, for example T1110 Brute Force |
| Log source | Event fields the rule actually reads |
| Evidence | Test or example that makes the rule fire |
| False positives | Known benign causes an analyst should check first |
| Severity rationale | Why the severity is set at that level |
| Playbook | Incident playbook an analyst opens when it fires |

## Example mapping rows

These rows are templates for the rule families this toolkit is built
around. Replace the evidence column with a real test name from this
repository before presenting any row as proven coverage.

| Behaviour | Tactic | Technique | First analyst check |
|---|---|---|---|
| Repeated failed logins from one source | Credential Access | T1110 Brute Force | Is this a locked service account retrying? |
| Login from an unusual location or hour | Initial Access | T1078 Valid Accounts | Did the user travel or change shifts? |
| Burst of outbound connections to rare hosts | Command and Control | T1071 Application Layer Protocol | Is this a software update or backup job? |
| Large outbound transfer after discovery activity | Exfiltration | T1048 Exfiltration Over Alternative Protocol | Is this an approved cloud sync? |
| Privilege change followed by sensitive access | Privilege Escalation | T1078 Valid Accounts | Was there an approved change ticket? |

## Sigma-style rule sketch

Detection-as-code keeps rules reviewable. The sketch below shows the
shape a rule should take when exported for review; the engine in this
repository remains the source of truth for what actually runs.

```yaml
title: Repeated Failed Logins From Single Source
id: soc-auth-001
status: test
description: Multiple failed authentications from one source in a short window.
logsource:
  product: authentication
detection:
  selection:
    event_type: login_failure
  timeframe: 5m
  condition: selection | count(source_ip) > 10
level: high
tags:
  - attack.credential_access
  - attack.t1110
falsepositives:
  - Locked service account retrying with a stale password
  - User with an expired saved credential
```

## Validation checklist

Before a coverage row is described as working, confirm all of the
following:

1. A supplied example or synthetic event makes the rule fire.
2. A benign look-alike event does not fire, or the false-positive note
   explains why it does.
3. The alert carries the tactic, technique, severity, and source fields
   an analyst needs without opening raw logs.
4. Correlated alerts group into one incident instead of flooding a queue.
5. The linked playbook names the first three analyst actions.
6. The executive report counts the incident once, at its final severity.

## Analyst queue discipline

- Deduplicate repeated alerts from the same source and behaviour.
- Correlate by host, account, and time window before assigning severity.
- Estimate blast radius from affected hosts and accounts actually seen in
  events, never from assumptions.
- Record the disposition of every incident: true positive, benign true
  positive, or false positive, with a one-line reason.
- Feed false-positive dispositions back into rule tuning; a tuned rule
  keeps its history in the changelog.

## Reporting

A credible SOC report separates three numbers: events ingested, alerts
raised, and incidents confirmed after triage. Coverage is reported as
techniques with at least one validated rule, alongside the techniques
with no rule yet. Naming the gaps is part of the report, not a weakness
to hide.
