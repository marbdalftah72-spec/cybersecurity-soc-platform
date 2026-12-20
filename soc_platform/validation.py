"""Input validation helpers shared by every subsystem.

Validation is strict and explicit: bad network indicators, ports, hashes or
identifiers are rejected at the boundary instead of silently entering the
detection pipeline.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{2,64}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}


class ValidationError(ValueError):
    """Raised when user or feed input fails validation."""


def is_valid_ip(value: Any) -> bool:
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def is_private_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_private
    except ValueError:
        return False


def validate_ip(value: Any, field: str = "ip") -> str:
    text = str(value).strip()
    if not is_valid_ip(text):
        raise ValidationError(f"{field} is not a valid IP address: {value!r}")
    return str(ipaddress.ip_address(text))


def validate_cidr(value: Any) -> str:
    try:
        return str(ipaddress.ip_network(str(value).strip(), strict=False))
    except ValueError as exc:
        raise ValidationError(f"not a valid CIDR network: {value!r}") from exc


def ip_in_cidr(ip: str, cidr: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False


def is_valid_hostname(value: Any) -> bool:
    return bool(_HOSTNAME_RE.match(str(value).strip()))


def validate_hostname(value: Any, field: str = "hostname") -> str:
    text = str(value).strip().lower().rstrip(".")
    if not is_valid_hostname(text):
        raise ValidationError(f"{field} is not a valid hostname: {value!r}")
    return text


def validate_domain(value: Any) -> str:
    text = validate_hostname(value, "domain")
    if "." not in text:
        raise ValidationError(f"domain must contain a dot: {value!r}")
    return text


def is_valid_email(value: Any) -> bool:
    return bool(_EMAIL_RE.match(str(value).strip()))


def validate_email(value: Any) -> str:
    text = str(value).strip().lower()
    if not is_valid_email(text):
        raise ValidationError(f"not a valid email address: {value!r}")
    return text


def validate_port(value: Any, field: str = "port") -> int:
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"{field} must be an integer: {value!r}") from exc
    if not 0 <= port <= 65535:
        raise ValidationError(f"{field} out of range 0-65535: {port}")
    return port


def hash_type(value: Any) -> str | None:
    text = str(value).strip()
    if _HEX_RE.match(text) and len(text) in HASH_LENGTHS:
        return HASH_LENGTHS[len(text)]
    return None


def validate_hash(value: Any) -> str:
    text = str(value).strip().lower()
    if hash_type(text) is None:
        raise ValidationError(f"not a recognized file hash: {value!r}")
    return text


def validate_cve(value: Any) -> str:
    text = str(value).strip().upper()
    if not _CVE_RE.match(text):
        raise ValidationError(f"not a valid CVE identifier: {value!r}")
    return text


def validate_username(value: Any) -> str:
    text = str(value).strip()
    if not _USERNAME_RE.match(text):
        raise ValidationError(f"invalid username: {value!r}")
    return text


def validate_url(value: Any) -> str:
    text = str(value).strip()
    if not re.match(r"^https?://[^\s/$.?#].[^\s]*$", text, re.IGNORECASE):
        raise ValidationError(f"not a valid http(s) URL: {value!r}")
    return text


def validate_non_empty(value: Any, field: str, max_len: int = 500) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValidationError(f"{field} must not be empty")
    if len(text) > max_len:
        raise ValidationError(f"{field} exceeds {max_len} characters")
    return text


def validate_range(value: Any, low: float, high: float, field: str) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"{field} must be numeric: {value!r}") from exc
    if not low <= number <= high:
        raise ValidationError(f"{field} must be between {low} and {high}: {number}")
    return number


def sanitize_text(value: Any, max_len: int = 2000) -> str:
    """Strip control characters that break logs and reports."""
    text = str(value or "")
    text = "".join(ch for ch in text if ch == "\n" or ch == "\t" or ord(ch) >= 32)
    return text.strip()[:max_len]


def validate_indicator(indicator_type: str, value: Any) -> str:
    """Validate and normalize an IOC value according to its type."""
    kind = str(indicator_type).strip().lower()
    if kind == "ip":
        return validate_ip(value, "indicator")
    if kind == "domain":
        return validate_domain(value)
    if kind == "hash":
        return validate_hash(value)
    if kind == "url":
        return validate_url(value)
    if kind == "email":
        return validate_email(value)
    raise ValidationError(f"unsupported indicator type: {indicator_type!r}")
