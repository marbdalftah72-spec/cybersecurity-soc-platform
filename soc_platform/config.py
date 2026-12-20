"""Platform configuration with environment overrides and validation."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .validation import ValidationError


@dataclass
class SLAConfig:
    """Response-time targets in minutes, keyed by severity name."""
    targets: dict[str, int] = field(default_factory=lambda: {
        "critical": 30, "high": 120, "medium": 480, "low": 1440, "info": 4320})

    def target_minutes(self, severity: str) -> int:
        return self.targets.get(severity.lower(), 480)


@dataclass
class SOCConfig:
    organization: str = "Example Organization"
    data_file: str = "soc_data.json"
    correlation_window_minutes: int = 60
    correlation_min_alerts: int = 3
    dedupe_window_minutes: int = 15
    max_events_retained: int = 100000
    auto_create_incidents: bool = True
    incident_score_threshold: float = 70.0
    exfiltration_bytes_threshold: int = 50_000_000
    brute_force_threshold: int = 5
    port_scan_threshold: int = 10
    sla: SLAConfig = field(default_factory=SLAConfig)

    def validate(self) -> "SOCConfig":
        if self.correlation_window_minutes < 1:
            raise ValidationError("correlation_window_minutes must be >= 1")
        if self.correlation_min_alerts < 2:
            raise ValidationError("correlation_min_alerts must be >= 2")
        if not 0 <= self.incident_score_threshold <= 200:
            raise ValidationError("incident_score_threshold out of range")
        if self.max_events_retained < 100:
            raise ValidationError("max_events_retained must be >= 100")
        for severity, minutes in self.sla.targets.items():
            if minutes < 1:
                raise ValidationError(f"SLA target for {severity} must be >= 1 minute")
        return self

    def to_dict(self) -> dict[str, Any]:
        data = {k: v for k, v in self.__dict__.items() if k != "sla"}
        data["sla"] = {"targets": dict(self.sla.targets)}
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SOCConfig":
        data = dict(data)
        sla_data = data.pop("sla", {}) or {}
        known = {f for f in cls.__dataclass_fields__} - {"sla"}  # type: ignore[attr-defined]
        config = cls(**{k: v for k, v in data.items() if k in known})
        if isinstance(sla_data, dict) and "targets" in sla_data:
            config.sla = SLAConfig(targets=dict(sla_data["targets"]))
        return config.validate()

    @classmethod
    def from_file(cls, path: str | Path) -> "SOCConfig":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    @classmethod
    def from_env(cls, prefix: str = "SOC_") -> "SOCConfig":
        """Build config from environment variables such as SOC_ORGANIZATION."""
        config = cls()
        env = os.environ
        if f"{prefix}ORGANIZATION" in env:
            config.organization = env[f"{prefix}ORGANIZATION"]
        if f"{prefix}DATA_FILE" in env:
            config.data_file = env[f"{prefix}DATA_FILE"]
        for name in ("correlation_window_minutes", "correlation_min_alerts",
                     "dedupe_window_minutes", "max_events_retained",
                     "brute_force_threshold", "port_scan_threshold"):
            key = prefix + name.upper()
            if key in env:
                setattr(config, name, int(env[key]))
        if f"{prefix}AUTO_CREATE_INCIDENTS" in env:
            config.auto_create_incidents = env[f"{prefix}AUTO_CREATE_INCIDENTS"].lower() in (
                "1", "true", "yes", "on")
        if f"{prefix}INCIDENT_SCORE_THRESHOLD" in env:
            config.incident_score_threshold = float(env[f"{prefix}INCIDENT_SCORE_THRESHOLD"])
        return config.validate()
