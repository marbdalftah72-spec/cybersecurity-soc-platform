"""End-to-end walkthrough of the SOC Platform library API.

Run from the project root:  python3 examples/quickstart.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soc_platform import SOCConfig, SOCPlatform  # noqa: E402


def main() -> None:
    soc = SOCPlatform(SOCConfig(organization="Example Organization"))

    # Inventory and threat intelligence
    soc.add_asset(name="VPN Gateway", hostname="vpn-gateway",
                  ip_address="10.0.0.10", asset_type="network_device",
                  criticality=5, internet_facing=True, services=["vpn"])
    workstation = soc.add_asset(name="Workstation 014", hostname="ws-014",
                                ip_address="10.0.0.25",
                                asset_type="workstation", criticality=3)
    soc.add_indicator("ip", "203.0.113.77", confidence=95,
                      source="partner-feed",
                      description="Credential-stuffing source")

    # A custom detection rule
    soc.add_rule({
        "id": "CUSTOM-001", "name": "Root login", "severity": "critical",
        "tactic": "initial_access",
        "conditions": [
            {"field": "username", "operator": "eq", "value": "root"},
            {"field": "outcome", "operator": "eq", "value": "success"},
        ],
    })

    # Ingest an attack sequence
    events = [
        {"source": "identity", "event_type": "login", "outcome": "failure",
         "src_ip": "203.0.113.77", "username": "admin",
         "hostname": "vpn-gateway"} for _ in range(7)
    ]
    events += [
        {"source": "identity", "event_type": "login", "outcome": "success",
         "src_ip": "203.0.113.77", "username": "root",
         "hostname": "vpn-gateway"},
        {"source": "proxy", "event_type": "network", "outcome": "success",
         "src_ip": "10.0.0.25", "dst_ip": "198.51.100.9",
         "bytes_out": 95_000_000, "hostname": "ws-014"},
    ]
    result = soc.ingest_batch(events, actor="quickstart")
    print(f"Ingested {result['events_ingested']} events, "
          f"{len(result['alerts'])} alerts, "
          f"{len(result['incidents_created'])} incidents")

    # Vulnerability management
    soc.add_vulnerability(title="Remote code execution in VPN firmware",
                          asset_id=workstation.id, cve="CVE-2024-12345",
                          cvss=9.8, exploit_probability=0.92,
                          known_exploited=True)
    for row in soc.prioritized_vulnerabilities():
        print(f"Vulnerability priority {row['priority']}: {row['title']}")

    # Work the incident with a playbook
    incidents = soc.list_incidents()["items"]
    if incidents:
        incident = incidents[0]
        soc.assign_incident(incident["id"], "alice", actor="quickstart")
        for playbook in soc.recommend_playbooks(incident["id"]):
            print(f"Recommended playbook: {playbook['name']}")
            run = soc.run_playbook(playbook["id"], incident["id"], "alice")
            status = soc.complete_playbook_step(run["run_id"], 0, "alice",
                                                note="verified source")
            print(f"Playbook progress: {status['done']}/{status['total']}")

    print("\nDashboard incidents:", soc.dashboard()["incidents"])
    print("\n" + soc.report("executive"))


if __name__ == "__main__":
    main()
