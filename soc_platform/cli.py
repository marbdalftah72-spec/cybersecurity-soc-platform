"""Command-line interface for the Cybersecurity SOC Platform.

Examples:
    python -m soc_platform demo
    python -m soc_platform --data soc.json ingest events.jsonl
    python -m soc_platform --data soc.json dashboard
    python -m soc_platform --data soc.json report --kind executive
    python -m soc_platform rules
    python -m soc_platform health
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .api import SOCPlatform
from .config import SOCConfig
from .events import parse_csv_events, parse_json_lines, parse_key_value_line
from .validation import ValidationError


def _platform(args: argparse.Namespace) -> SOCPlatform:
    config = SOCConfig.from_env()
    if args.data:
        config.data_file = args.data
    if args.organization:
        config.organization = args.organization
    platform = SOCPlatform(config)
    platform.load()
    return platform


def _print(payload: Any) -> None:
    if isinstance(payload, str):
        print(payload)
    else:
        print(json.dumps(payload, indent=2, default=str))


def demo_events() -> list[dict[str, Any]]:
    """A realistic synthetic attack scenario used by the demo command."""
    events: list[dict[str, Any]] = []
    for index in range(8):  # brute force burst
        events.append({
            "source": "identity", "event_type": "login", "outcome": "failure",
            "src_ip": "203.0.113.77", "dst_ip": "10.0.0.10",
            "username": "admin", "hostname": "vpn-gateway",
            "message": f"Failed login attempt {index + 1}"})
    events.append({
        "source": "identity", "event_type": "login", "outcome": "success",
        "src_ip": "203.0.113.77", "dst_ip": "10.0.0.10",
        "username": "admin", "hostname": "vpn-gateway",
        "message": "Login succeeded after failures"})
    events.append({
        "source": "endpoint", "event_type": "process",
        "src_ip": "10.0.0.25", "hostname": "ws-014", "username": "admin",
        "process": "powershell.exe -enc aGVsbG8=",
        "file_hash": "a" * 64, "message": "Encoded PowerShell launched"})
    events.append({
        "source": "identity", "event_type": "privilege_escalation",
        "outcome": "success", "src_ip": "10.0.0.25", "hostname": "ws-014",
        "username": "admin", "message": "Account added to domain admins"})
    events.append({
        "source": "proxy", "event_type": "network", "outcome": "success",
        "src_ip": "10.0.0.25", "dst_ip": "198.51.100.9",
        "domain": "files.example.net", "bytes_out": 120_000_000,
        "hostname": "ws-014", "username": "admin",
        "message": "Large outbound upload"})
    for port in range(20, 34):  # port scan burst
        events.append({
            "source": "firewall", "event_type": "connection",
            "outcome": "failure", "src_ip": "203.0.113.99",
            "dst_ip": "10.0.0.10", "dst_port": port,
            "message": f"Connection refused on port {port}"})
    return events


def cmd_demo(args: argparse.Namespace) -> int:
    platform = SOCPlatform(SOCConfig(
        organization=args.organization or "Demo Organization"))
    platform.add_asset(name="VPN Gateway", hostname="vpn-gateway",
                       ip_address="10.0.0.10", asset_type="network_device",
                       criticality=5, internet_facing=True,
                       services=["vpn", "https"])
    platform.add_asset(name="Workstation 014", hostname="ws-014",
                       ip_address="10.0.0.25", asset_type="workstation",
                       criticality=3)
    platform.add_indicator("ip", "203.0.113.77", confidence=95,
                           source="demo-feed",
                           description="Known credential-stuffing source")
    platform.add_indicator("hash", "a" * 64, confidence=99,
                           source="demo-feed",
                           description="Known malware sample")
    result = platform.ingest_batch(demo_events(), actor="demo")
    _print({"events_ingested": result["events_ingested"],
            "alerts_raised": len(result["alerts"]),
            "incidents_created": len(result["incidents_created"]),
            "dashboard": platform.dashboard()})
    print("\n" + platform.report("executive"))
    if args.data:
        platform.config.data_file = args.data
        platform.save()
        print(f"Saved demo state to {args.data}")
    return 0


def cmd_ingest(args: argparse.Namespace) -> int:
    platform = _platform(args)
    text = Path(args.file).read_text(encoding="utf-8") \
        if args.file != "-" else sys.stdin.read()
    if args.format == "jsonl":
        records = parse_json_lines(text)
    elif args.format == "csv":
        records = parse_csv_events(text)
    elif args.format == "kv":
        records = [parse_key_value_line(line) for line in text.splitlines()
                   if line.strip()]
    else:  # json
        data = json.loads(text)
        records = data if isinstance(data, list) else [data]
    result = platform.ingest_batch(records, actor=args.actor)
    platform.save()
    _print({"events_ingested": result["events_ingested"],
            "errors": result["errors"],
            "alerts_raised": len(result["alerts"]),
            "incidents_created": len(result["incidents_created"])})
    return 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    _print(_platform(args).dashboard())
    return 0


def cmd_health(args: argparse.Namespace) -> int:
    _print(_platform(args).health())
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    platform = _platform(args)
    text = platform.report(args.kind, incident_id=args.incident)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Wrote {args.kind} report to {args.output}")
    else:
        print(text)
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    platform = _platform(args)
    for rule in platform.list_rules():
        state = "enabled" if rule["enabled"] else "disabled"
        print(f"{rule['id']:<10} {rule['severity']:<9} {state:<9} "
              f"{rule['name']}  [{rule['tactic'] or '-'}]")
    return 0


def cmd_alerts(args: argparse.Namespace) -> int:
    platform = _platform(args)
    _print(platform.list_alerts(severity=args.severity, status=args.status,
                                query=args.query, per_page=args.limit))
    return 0


def cmd_incidents(args: argparse.Namespace) -> int:
    platform = _platform(args)
    _print(platform.list_incidents(status=args.status,
                                   severity=args.severity,
                                   per_page=args.limit))
    return 0


def cmd_add_asset(args: argparse.Namespace) -> int:
    platform = _platform(args)
    asset = platform.add_asset(
        actor=args.actor, name=args.name, hostname=args.hostname,
        ip_address=args.ip, asset_type=args.type, owner=args.owner,
        criticality=args.criticality, internet_facing=args.internet_facing)
    platform.save()
    _print(asset.to_dict())
    return 0


def cmd_add_indicator(args: argparse.Namespace) -> int:
    platform = _platform(args)
    indicator = platform.add_indicator(
        args.type, args.value, actor=args.actor,
        confidence=args.confidence, source=args.source,
        description=args.description)
    platform.save()
    _print(indicator.to_dict())
    return 0


def cmd_search(args: argparse.Namespace) -> int:
    _print(_platform(args).search(args.query))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc-platform",
        description="Cybersecurity SOC Platform command-line interface")
    parser.add_argument("--data", default="",
                        help="path to the JSON state file")
    parser.add_argument("--organization", default="",
                        help="organization name shown in reports")
    parser.add_argument("--actor", default="cli",
                        help="actor name recorded in the audit log")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="run a synthetic attack scenario")
    ingest = sub.add_parser("ingest", help="ingest events from a file")
    ingest.add_argument("file", help="input file, or - for stdin")
    ingest.add_argument("--format", choices=["json", "jsonl", "csv", "kv"],
                        default="jsonl")
    sub.add_parser("dashboard", help="show operational metrics")
    sub.add_parser("health", help="show platform health")
    report = sub.add_parser("report", help="generate a report")
    report.add_argument("--kind", default="executive",
                        choices=["executive", "incident", "alerts_csv",
                                 "incidents_csv", "vulnerabilities_csv",
                                 "json"])
    report.add_argument("--incident", default="")
    report.add_argument("--output", default="")
    sub.add_parser("rules", help="list detection rules")
    alerts = sub.add_parser("alerts", help="list alerts")
    alerts.add_argument("--severity", default="")
    alerts.add_argument("--status", default="")
    alerts.add_argument("--query", default="")
    alerts.add_argument("--limit", type=int, default=50)
    incidents = sub.add_parser("incidents", help="list incidents")
    incidents.add_argument("--severity", default="")
    incidents.add_argument("--status", default="")
    incidents.add_argument("--limit", type=int, default=50)
    asset = sub.add_parser("add-asset", help="register an asset")
    asset.add_argument("--name", required=True)
    asset.add_argument("--hostname", default="")
    asset.add_argument("--ip", default="")
    asset.add_argument("--type", default="server")
    asset.add_argument("--owner", default="")
    asset.add_argument("--criticality", type=int, default=3)
    asset.add_argument("--internet-facing", action="store_true")
    indicator = sub.add_parser("add-indicator",
                               help="add a threat-intelligence indicator")
    indicator.add_argument("--type", required=True,
                           choices=["ip", "domain", "hash", "url", "email"])
    indicator.add_argument("--value", required=True)
    indicator.add_argument("--confidence", type=int, default=80)
    indicator.add_argument("--source", default="manual")
    indicator.add_argument("--description", default="")
    search = sub.add_parser("search", help="search across the platform")
    search.add_argument("query")
    return parser


COMMANDS = {"demo": cmd_demo, "ingest": cmd_ingest,
            "dashboard": cmd_dashboard, "health": cmd_health,
            "report": cmd_report, "rules": cmd_rules, "alerts": cmd_alerts,
            "incidents": cmd_incidents, "add-asset": cmd_add_asset,
            "add-indicator": cmd_add_indicator, "search": cmd_search}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return COMMANDS[args.command](args)
    except (ValidationError, ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
