"""Event ingestion and normalization.

Raw records arrive in many shapes (firewall, identity provider, endpoint
agent, proxy). This module maps common field aliases onto the canonical
:class:`~soc_platform.models.Event`, validates network fields, and can parse
simple ``key=value`` log lines.
"""
from __future__ import annotations

import csv
import io
import json
import re
from typing import Any, Iterable

from .models import Event, Severity
from .utils import parse_timestamp
from .validation import ValidationError, is_valid_ip, sanitize_text, validate_port

ALIASES: dict[str, tuple[str, ...]] = {
    "source": ("source", "vendor", "product", "log_source", "sourcetype"),
    "event_type": ("event_type", "type", "category", "action_type", "eventtype"),
    "message": ("message", "msg", "description", "detail"),
    "severity": ("severity", "level", "priority"),
    "src_ip": ("src_ip", "source_ip", "src", "client_ip", "remote_ip"),
    "dst_ip": ("dst_ip", "destination_ip", "dst", "server_ip", "dest_ip"),
    "src_port": ("src_port", "source_port", "sport"),
    "dst_port": ("dst_port", "destination_port", "dport", "port"),
    "hostname": ("hostname", "host", "computer", "device_name"),
    "username": ("username", "user", "account", "actor"),
    "asset_id": ("asset_id", "asset"),
    "bytes_out": ("bytes_out", "bytes_sent", "out_bytes", "upload_bytes"),
    "bytes_in": ("bytes_in", "bytes_received", "in_bytes", "download_bytes"),
    "file_hash": ("file_hash", "hash", "sha256", "md5", "filehash"),
    "domain": ("domain", "dns_query", "query", "fqdn"),
    "url": ("url", "uri", "request_url"),
    "process": ("process", "process_name", "image", "command"),
    "action": ("action", "operation"),
    "outcome": ("outcome", "result", "status", "success"),
    "timestamp": ("timestamp", "time", "ts", "@timestamp", "event_time"),
}

_KV_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')


def _pick(raw: dict[str, Any], names: tuple[str, ...]) -> Any:
    lowered = {str(k).lower(): v for k, v in raw.items()}
    for name in names:
        if name in lowered and lowered[name] not in (None, ""):
            return lowered[name]
    return None


def normalize_event(raw: dict[str, Any]) -> Event:
    """Convert one raw record into a validated canonical event."""
    if not isinstance(raw, dict):
        raise ValidationError(f"event must be an object, got {type(raw).__name__}")
    values: dict[str, Any] = {}
    for field_name, aliases in ALIASES.items():
        value = _pick(raw, aliases)
        if value is not None:
            values[field_name] = value

    source = sanitize_text(values.get("source", "unknown"), 100) or "unknown"
    event_type = sanitize_text(values.get("event_type", "generic"), 100) or "generic"
    severity = Severity.parse(values["severity"]) if "severity" in values else Severity.INFO

    src_ip = str(values.get("src_ip", "")).strip()
    dst_ip = str(values.get("dst_ip", "")).strip()
    for label, ip in (("src_ip", src_ip), ("dst_ip", dst_ip)):
        if ip and not is_valid_ip(ip):
            raise ValidationError(f"{label} is not a valid IP address: {ip!r}")

    def _port(name: str) -> int | None:
        return validate_port(values[name], name) if name in values else None

    def _int(name: str) -> int:
        try:
            return max(0, int(values.get(name, 0)))
        except (TypeError, ValueError):
            return 0

    outcome = str(values.get("outcome", "")).strip().lower()
    if outcome in ("true", "1", "succeeded", "allow", "allowed"):
        outcome = "success"
    elif outcome in ("false", "0", "failed", "deny", "denied", "blocked"):
        outcome = "failure"

    timestamp = parse_timestamp(values["timestamp"]) if "timestamp" in values else None
    event = Event(
        source=source,
        event_type=event_type.lower().replace(" ", "_"),
        message=sanitize_text(values.get("message", "")),
        severity=severity,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=_port("src_port"),
        dst_port=_port("dst_port"),
        hostname=str(values.get("hostname", "")).strip().lower(),
        username=str(values.get("username", "")).strip(),
        asset_id=str(values.get("asset_id", "")).strip(),
        bytes_out=_int("bytes_out"),
        bytes_in=_int("bytes_in"),
        file_hash=str(values.get("file_hash", "")).strip().lower(),
        domain=str(values.get("domain", "")).strip().lower().rstrip("."),
        url=str(values.get("url", "")).strip(),
        process=sanitize_text(values.get("process", ""), 300),
        action=str(values.get("action", "")).strip().lower(),
        outcome=outcome,
        raw=dict(raw),
    )
    if timestamp is not None:
        event.timestamp = timestamp
    if raw.get("id"):
        event.id = str(raw["id"])
    return event


def parse_key_value_line(line: str) -> dict[str, Any]:
    """Parse ``src_ip=10.0.0.1 action=login outcome=failure`` style lines."""
    record: dict[str, Any] = {}
    for key, value in _KV_RE.findall(line):
        record[key] = value.strip('"')
    if not record:
        raise ValidationError(f"no key=value pairs found in line: {line!r}")
    return record


def parse_json_lines(text: str) -> list[dict[str, Any]]:
    records = []
    for number, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ValidationError(f"invalid JSON on line {number}: {exc}") from exc
    return records


def parse_csv_events(text: str) -> list[dict[str, Any]]:
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        raise ValidationError("CSV input has no header row")
    return [dict(row) for row in reader]


def normalize_batch(records: Iterable[dict[str, Any]]) -> tuple[list[Event], list[str]]:
    """Normalize many records, collecting per-record errors instead of failing."""
    events: list[Event] = []
    errors: list[str] = []
    for index, record in enumerate(records):
        try:
            events.append(normalize_event(record))
        except (ValidationError, ValueError) as exc:
            errors.append(f"record {index}: {exc}")
    return events, errors


def deduplicate(events: Iterable[Event]) -> list[Event]:
    """Keep the first event for each fingerprint + minute bucket."""
    seen: set[tuple[str, str]] = set()
    unique: list[Event] = []
    for event in events:
        bucket = event.timestamp.strftime("%Y-%m-%dT%H:%M")
        key = (event.fingerprint(), bucket)
        if key in seen:
            continue
        seen.add(key)
        unique.append(event)
    return unique
