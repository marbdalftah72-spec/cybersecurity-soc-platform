# Architecture

## Design goals

1. **Zero dependencies.** Everything runs on the Python standard library, so
   the platform works anywhere Python 3.10+ runs — a laptop, a container, or
   an air-gapped analysis host.
2. **Clear subsystem boundaries.** Each concern (detection, correlation,
   incidents, intel, vulnerabilities, playbooks, auth, audit, metrics,
   reporting) is its own module with a small, testable surface.
3. **One facade.** `SOCPlatform` in `api.py` wires the subsystems together
   and is the only object most callers need. It is deliberately shaped like
   a REST API (resource-oriented methods, dict payloads, pagination) so an
   HTTP layer can be added without redesign.
4. **Audit everything.** Every mutating facade operation appends to a
   SHA-256 hash-chained audit log; tampering with history breaks the chain.

## Data flow

```text
raw records (JSON / JSONL / CSV / key=value)
        |
        v
events.normalize_*  ---- validation.py (strict field checks)
        |
        v
asset enrichment (IP / hostname lookup)
        |
        +--------------------+---------------------+
        v                    v                     v
detection engine      threat-intel matching    storage (events)
(threshold rules)     (IP/domain/hash/URL)
        +--------------------+---------------------+
        v
alerts: suppression filter -> deduplication -> priority scoring
        |
        v
correlation: group by source IP / asset / host in a time window
        |
        v
incidents (auto-created above the score threshold) + playbooks
        |
        v
metrics / dashboard / reports (Markdown, CSV, JSON)
```

## Key decisions

- **Threshold rules are evaluated over batches.** A brute-force rule needs
  to count failures per source inside a window; single-event evaluation
  handles only threshold-1 rules. `ingest_batch` therefore runs the full
  engine, while `ingest_event` runs instant rules plus intel matching.
- **Correlation is score-gated.** Groups must reach
  `incident_score_threshold` (severity weights plus rule diversity) before
  an incident is opened, which keeps noise from paging responders.
- **Persistence is a JSON snapshot.** The store writes atomically
  (temp file + rename). The snapshot format is versioned and every model
  round-trips through `to_dict`/`from_dict`.
- **Passwords and tokens are never stored in clear text.** PBKDF2-HMAC-SHA256
  with per-user salts for passwords; only SHA-256 digests of session tokens.
- **CVSS estimation is a documented approximation** used for triage
  ordering, combined with exploit probability and known-exploited status.

## Extending the platform

- Add detection rules as dictionaries via `SOCPlatform.add_rule` or load a
  rule pack with `DetectionEngine.load_rule_pack`.
- Add playbooks with `PlaybookEngine.create`.
- Swap persistence by implementing the `Store` interface against a database.
- Wrap `SOCPlatform` in any web framework; methods already return plain
  dictionaries suitable for JSON serialization.
