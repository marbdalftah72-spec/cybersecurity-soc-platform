"""Asset inventory: registration, lookup, exposure and risk scoring."""
from __future__ import annotations

from datetime import timedelta

from .models import Asset, utcnow
from .validation import (ValidationError, is_valid_ip, validate_hostname,
                         validate_ip, validate_non_empty, validate_range)

ASSET_TYPES = ("server", "workstation", "network_device", "database",
               "application", "cloud_resource", "iot_device", "other")


class AssetManager:
    def create(self, name: str, hostname: str = "", ip_address: str = "",
               asset_type: str = "server", owner: str = "",
               environment: str = "production", criticality: int = 3,
               os_name: str = "", services: list[str] | None = None,
               tags: list[str] | None = None,
               internet_facing: bool = False) -> Asset:
        if asset_type not in ASSET_TYPES:
            raise ValidationError(f"unknown asset type: {asset_type!r}")
        return Asset(
            name=validate_non_empty(name, "name", 200),
            hostname=validate_hostname(hostname) if hostname else "",
            ip_address=validate_ip(ip_address, "ip_address") if ip_address else "",
            asset_type=asset_type, owner=owner, environment=environment,
            criticality=int(validate_range(criticality, 1, 5, "criticality")),
            os_name=os_name, services=list(services or []),
            tags=list(tags or []), internet_facing=internet_facing)

    def find_by_ip(self, assets: list[Asset], ip: str) -> Asset | None:
        if not is_valid_ip(ip):
            return None
        return next((a for a in assets if a.ip_address == ip), None)

    def find_by_hostname(self, assets: list[Asset], hostname: str) -> Asset | None:
        needle = hostname.strip().lower()
        return next((a for a in assets if a.hostname == needle), None)

    def search(self, assets: list[Asset], query: str) -> list[Asset]:
        needle = query.lower()
        return [a for a in assets
                if needle in a.name.lower() or needle in a.hostname
                or needle in a.ip_address or needle in a.owner.lower()
                or any(needle in tag.lower() for tag in a.tags)
                or any(needle in svc.lower() for svc in a.services)]

    def stale_assets(self, assets: list[Asset], days: int = 30) -> list[Asset]:
        cutoff = utcnow() - timedelta(days=days)
        return [a for a in assets if a.last_seen < cutoff]

    def exposure_score(self, asset: Asset, open_vulns: int = 0,
                       critical_vulns: int = 0) -> float:
        """0-100 exposure combining criticality, reachability and findings."""
        score = asset.criticality * 8                     # up to 40
        score += 20 if asset.internet_facing else 0
        score += min(25, open_vulns * 3)
        score += min(15, critical_vulns * 8)
        if asset.environment == "production":
            score += 5
        return float(min(100, score))

    def inventory_summary(self, assets: list[Asset]) -> dict:
        by_type: dict[str, int] = {}
        by_env: dict[str, int] = {}
        for asset in assets:
            by_type[asset.asset_type] = by_type.get(asset.asset_type, 0) + 1
            by_env[asset.environment] = by_env.get(asset.environment, 0) + 1
        return {"total": len(assets), "by_type": by_type,
                "by_environment": by_env,
                "internet_facing": sum(1 for a in assets if a.internet_facing),
                "critical_assets": sum(1 for a in assets if a.criticality >= 4),
                "stale": len(self.stale_assets(assets))}
