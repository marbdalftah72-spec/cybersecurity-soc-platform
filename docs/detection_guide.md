# Detection engineering guide

## Rule anatomy

A rule is a set of conditions over canonical event fields, plus metadata.
All conditions must match (logical AND).

```python
{
    "id": "CUSTOM-001",
    "name": "Successful root login from external address",
    "severity": "critical",
    "description": "Root should never log in directly.",
    "tactic": "initial_access",
    "technique": "T1078",
    "threshold": 1,
    "conditions": [
        {"field": "username", "operator": "eq", "value": "root"},
        {"field": "outcome", "operator": "eq", "value": "success"},
    ],
}
```

### Operators

`eq`, `ne`, `contains`, `startswith`, `endswith`, `gt`, `gte`, `lt`,
`lte`, `in`, `regex`, `exists`. String comparisons are case-insensitive.
Conditions can also reference fields that only exist in the raw record.

### Threshold rules

Set `threshold` above 1 to count matches inside `window_minutes`, grouped
by `group_by` (default `src_ip`). One alert is raised per burst, carrying
every contributing event id. The built-in brute-force rule (5 failures /
10 minutes / per source) and port-scan rule (10 failures / 5 minutes) work
this way.

## Built-in pack

| ID | Detection | Severity | Tactic |
| --- | --- | --- | --- |
| RULE-001 | Brute force login attempts | high | credential_access |
| RULE-002 | Possible port scan | medium | discovery |
| RULE-003 | Malware hash observed | critical | execution |
| RULE-004 | Privilege escalation | critical | privilege_escalation |
| RULE-005 | Large outbound transfer | high | exfiltration |
| RULE-006 | Suspicious process | high | execution |
| RULE-007 | Account created | medium | persistence |
| RULE-008 | Security tooling disabled | critical | defense_evasion |
| RULE-009 | Impossible travel login | high | initial_access |
| RULE-010 | DNS tunneling pattern | medium | command_and_control |

`DetectionEngine.coverage()` summarizes rule count and tactic coverage;
it is included in the dashboard output.

## Tuning guidance

- **Start with the defaults**, then measure the false-positive rate on the
  dashboard. A rate above roughly 20% usually means a threshold or an
  allow-list is missing.
- **Suppress known noise** with `AlertManager.add_suppression(rule_id=...,
  src_ip=..., hours=...)` instead of disabling a rule outright;
  suppressions expire.
- **Raise correlation sensitivity** by lowering
  `incident_score_threshold`, or require more evidence by raising
  `correlation_min_alerts`.
- **Feed threat intelligence** — intel matches create high-confidence
  alerts and lift correlation scores, which improves incident quality.
- **Test rules before shipping them**: build events with
  `normalize_event`, run `DetectionEngine.evaluate_batch`, and assert on
  the alert rule ids, exactly as `tests/test_detection.py` does.
