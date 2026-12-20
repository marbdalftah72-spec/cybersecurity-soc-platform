"""Cybersecurity SOC Platform.

A dependency-free security operations center toolkit: event ingestion,
detection rules, alert correlation, incident response, threat intelligence,
vulnerability management, playbooks, metrics, reporting and a
tamper-evident audit log.
"""
from .api import SOCPlatform
from .config import SOCConfig, SLAConfig
from .detection import Condition, DetectionEngine, Rule, builtin_rules
from .models import (Alert, AlertStatus, Asset, Event, Incident,
                     IncidentStatus, Indicator, Playbook, Severity, User,
                     Vulnerability)
from .validation import ValidationError

__version__ = "1.0.0"

__all__ = [
    "SOCPlatform", "SOCConfig", "SLAConfig", "Condition", "DetectionEngine",
    "Rule", "builtin_rules", "Alert", "AlertStatus", "Asset", "Event",
    "Incident", "IncidentStatus", "Indicator", "Playbook", "Severity",
    "User", "Vulnerability", "ValidationError", "__version__",
]
