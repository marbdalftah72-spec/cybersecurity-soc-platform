"""Core domain models for the Cybersecurity SOC Platform.

All models are plain dataclasses with dictionary round-tripping so they can be
persisted as JSON, exported in reports, or exchanged through the API facade
without any third-party dependency.
"""
from __future__ import annotations

import enum
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


class Severity(enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]

    @property
    def weight(self) -> int:
        return {"info": 1, "low": 5, "medium": 15, "high": 35, "critical": 70}[self.value]

    @classmethod
    def parse(cls, value: Any) -> "Severity":
        if isinstance(value, cls):
            return value
        text = str(value).strip().lower()
        aliases = {"informational": "info", "moderate": "medium", "sev1": "critical",
                   "sev2": "high", "sev3": "medium", "sev4": "low"}
        text = aliases.get(text, text)
        try:
            return cls(text)
        except ValueError as exc:
            raise ValueError(f"unknown severity: {value!r}") from exc

    @classmethod
    def from_score(cls, score: float) -> "Severity":
        if score >= 90:
            return cls.CRITICAL
        if score >= 65:
            return cls.HIGH
        if score >= 40:
            return cls.MEDIUM
        if score >= 15:
            return cls.LOW
        return cls.INFO


class IncidentStatus(enum.Enum):
    NEW = "new"
    TRIAGED = "triaged"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    ERADICATED = "eradicated"
    RECOVERED = "recovered"
    CLOSED = "closed"

    @property
    def is_open(self) -> bool:
        return self is not IncidentStatus.CLOSED


class AlertStatus(enum.Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    SUPPRESSED = "suppressed"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


@dataclass
class Event:
    """A normalized security event from any log source."""
    source: str
    event_type: str
    message: str = ""
    severity: Severity = Severity.INFO
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int | None = None
    dst_port: int | None = None
    hostname: str = ""
    username: str = ""
    asset_id: str = ""
    bytes_out: int = 0
    bytes_in: int = 0
    file_hash: str = ""
    domain: str = ""
    url: str = ""
    process: str = ""
    action: str = ""
    outcome: str = ""
    timestamp: datetime = field(default_factory=utcnow)
    raw: dict[str, Any] = field(default_factory=dict)
    id: str = field(default_factory=lambda: new_id("evt"))

    def fingerprint(self) -> str:
        parts = [self.source, self.event_type, self.src_ip, self.dst_ip,
                 str(self.dst_port), self.username, self.file_hash, self.domain]
        return "|".join(parts)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["timestamp"] = self.timestamp.isoformat()
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Event":
        data = dict(data)
        if "severity" in data:
            data["severity"] = Severity.parse(data["severity"])
        if isinstance(data.get("timestamp"), str):
            data["timestamp"] = datetime.fromisoformat(data["timestamp"])
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class Alert:
    title: str
    severity: Severity
    rule_id: str = ""
    event_ids: list[str] = field(default_factory=list)
    src_ip: str = ""
    asset_id: str = ""
    hostname: str = ""
    description: str = ""
    status: AlertStatus = AlertStatus.OPEN
    score: float = 0.0
    tags: list[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime = field(default_factory=utcnow)
    id: str = field(default_factory=lambda: new_id("alr"))

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["status"] = self.status.value
        data["created_at"] = self.created_at.isoformat()
        data["updated_at"] = self.updated_at.isoformat()
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Alert":
        data = dict(data)
        data["severity"] = Severity.parse(data.get("severity", "info"))
        data["status"] = AlertStatus(data.get("status", "open"))
        for key in ("created_at", "updated_at"):
            if isinstance(data.get(key), str):
                data[key] = datetime.fromisoformat(data[key])
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class Incident:
    title: str
    severity: Severity
    description: str = ""
    status: IncidentStatus = IncidentStatus.NEW
    alert_ids: list[str] = field(default_factory=list)
    asset_ids: list[str] = field(default_factory=list)
    assignee: str = ""
    commander: str = ""
    resolution: str = ""
    timeline: list[dict[str, Any]] = field(default_factory=list)
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime = field(default_factory=utcnow)
    closed_at: datetime | None = None
    id: str = field(default_factory=lambda: new_id("inc"))

    def add_timeline(self, actor: str, note: str) -> None:
        self.timeline.append({"at": utcnow().isoformat(), "actor": actor, "note": note})
        self.updated_at = utcnow()

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["status"] = self.status.value
        data["created_at"] = self.created_at.isoformat()
        data["updated_at"] = self.updated_at.isoformat()
        data["closed_at"] = self.closed_at.isoformat() if self.closed_at else None
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Incident":
        data = dict(data)
        data["severity"] = Severity.parse(data.get("severity", "medium"))
        data["status"] = IncidentStatus(data.get("status", "new"))
        for key in ("created_at", "updated_at", "closed_at"):
            if isinstance(data.get(key), str):
                data[key] = datetime.fromisoformat(data[key])
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class Asset:
    name: str
    hostname: str = ""
    ip_address: str = ""
    asset_type: str = "server"
    owner: str = ""
    environment: str = "production"
    criticality: int = 3  # 1 (low) .. 5 (mission critical)
    os_name: str = ""
    services: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    internet_facing: bool = False
    last_seen: datetime = field(default_factory=utcnow)
    id: str = field(default_factory=lambda: new_id("ast"))

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["last_seen"] = self.last_seen.isoformat()
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Asset":
        data = dict(data)
        if isinstance(data.get("last_seen"), str):
            data["last_seen"] = datetime.fromisoformat(data["last_seen"])
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class Indicator:
    """A threat-intelligence indicator of compromise (IOC)."""
    indicator_type: str  # ip | domain | hash | url | email
    value: str
    severity: Severity = Severity.HIGH
    confidence: int = 80  # 0..100
    source: str = "manual"
    description: str = ""
    tags: list[str] = field(default_factory=list)
    first_seen: datetime = field(default_factory=utcnow)
    expires_at: datetime | None = None
    id: str = field(default_factory=lambda: new_id("ioc"))

    def is_active(self, at: datetime | None = None) -> bool:
        at = at or utcnow()
        return self.expires_at is None or self.expires_at > at

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["first_seen"] = self.first_seen.isoformat()
        data["expires_at"] = self.expires_at.isoformat() if self.expires_at else None
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Indicator":
        data = dict(data)
        data["severity"] = Severity.parse(data.get("severity", "high"))
        for key in ("first_seen", "expires_at"):
            if isinstance(data.get(key), str):
                data[key] = datetime.fromisoformat(data[key])
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class Vulnerability:
    title: str
    asset_id: str
    cve: str = ""
    cvss: float = 0.0
    exploit_probability: float = 0.0  # 0..1, EPSS-style
    known_exploited: bool = False
    status: str = "open"  # open | in_progress | remediated | accepted_risk
    description: str = ""
    discovered_at: datetime = field(default_factory=utcnow)
    remediated_at: datetime | None = None
    id: str = field(default_factory=lambda: new_id("vul"))

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["discovered_at"] = self.discovered_at.isoformat()
        data["remediated_at"] = self.remediated_at.isoformat() if self.remediated_at else None
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Vulnerability":
        data = dict(data)
        for key in ("discovered_at", "remediated_at"):
            if isinstance(data.get(key), str):
                data[key] = datetime.fromisoformat(data[key])
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class PlaybookStep:
    name: str
    description: str = ""
    action: str = "manual"  # manual | isolate_host | block_ip | disable_account | collect_logs | notify
    required: bool = True
    owner_role: str = "analyst"


@dataclass
class Playbook:
    name: str
    trigger: str = ""
    severity_min: Severity = Severity.MEDIUM
    steps: list[PlaybookStep] = field(default_factory=list)
    description: str = ""
    id: str = field(default_factory=lambda: new_id("pbk"))

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity_min"] = self.severity_min.value
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Playbook":
        data = dict(data)
        data["severity_min"] = Severity.parse(data.get("severity_min", "medium"))
        data["steps"] = [PlaybookStep(**s) if isinstance(s, dict) else s
                         for s in data.get("steps", [])]
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class User:
    username: str
    role: str = "analyst"  # viewer | analyst | responder | admin
    email: str = ""
    password_hash: str = ""
    active: bool = True
    created_at: datetime = field(default_factory=utcnow)
    id: str = field(default_factory=lambda: new_id("usr"))

    def public_dict(self) -> dict[str, Any]:
        return {"id": self.id, "username": self.username, "role": self.role,
                "email": self.email, "active": self.active,
                "created_at": self.created_at.isoformat()}

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["created_at"] = self.created_at.isoformat()
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "User":
        data = dict(data)
        if isinstance(data.get("created_at"), str):
            data["created_at"] = datetime.fromisoformat(data["created_at"])
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})
