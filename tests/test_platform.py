import json
import tempfile
import unittest
from pathlib import Path

from soc_platform import SOCConfig, SOCPlatform
from soc_platform.cli import demo_events, main
from soc_platform.config import SOCConfig as Config
from soc_platform.validation import ValidationError


class TestPlatformFlow(unittest.TestCase):
    def setUp(self):
        self.platform = SOCPlatform(SOCConfig(organization="Test Org"))

    def test_demo_scenario_end_to_end(self):
        self.platform.add_asset(name="VPN", hostname="vpn-gateway",
                                ip_address="10.0.0.10", criticality=5,
                                internet_facing=True)
        self.platform.add_indicator("ip", "203.0.113.77", confidence=95)
        result = self.platform.ingest_batch(demo_events(), actor="test")
        self.assertEqual(result["events_ingested"], len(demo_events()))
        self.assertGreaterEqual(len(result["alerts"]), 4)
        titles = {a["title"] for a in result["alerts"]}
        self.assertIn("Brute force login attempts", titles)
        self.assertIn("Large outbound transfer", titles)
        self.assertGreaterEqual(len(result["incidents_created"]), 1)

    def test_single_event_ingest_with_intel(self):
        self.platform.add_indicator("domain", "bad.example.com")
        result = self.platform.ingest_event(
            {"source": "proxy", "event_type": "network",
             "domain": "bad.example.com", "src_ip": "10.0.0.9"})
        self.assertEqual(len(result["alerts"]), 1)
        self.assertEqual(result["alerts"][0]["rule_id"], "INTEL-001")

    def test_dashboard_and_reports(self):
        self.platform.ingest_batch(demo_events())
        dashboard = self.platform.dashboard()
        self.assertEqual(dashboard["organization"], "Test Org")
        self.assertGreater(dashboard["alerts"]["total"], 0)
        report = self.platform.report("executive")
        self.assertIn("# SOC Executive Report — Test Org", report)
        self.assertIn("Open incidents", report)
        self.assertIn("id,created_at", self.platform.report("alerts_csv"))
        payload = json.loads(self.platform.report("json"))
        self.assertIn("incidents", payload)

    def test_incident_workflow_via_api(self):
        incident = self.platform.create_incident(
            "Suspicious login", "high", actor="alice")
        self.platform.assign_incident(incident.id, "bob", actor="alice")
        self.platform.transition_incident(incident.id, "triaged", "bob")
        self.platform.transition_incident(
            incident.id, "closed", "bob", resolution="Benign travel")
        listing = self.platform.list_incidents(status="closed")
        self.assertEqual(listing["total"], 1)
        report = self.platform.report("incident", incident_id=incident.id)
        self.assertIn("Benign travel", report)

    def test_alert_triage_via_api(self):
        self.platform.ingest_event(
            {"event_type": "privilege_escalation", "outcome": "success",
             "src_ip": "10.0.0.3"})
        alert_id = self.platform.list_alerts()["items"][0]["id"]
        alert = self.platform.triage_alert(alert_id, "acknowledge", "alice")
        self.assertEqual(alert.status.value, "acknowledged")
        with self.assertRaises(ValidationError):
            self.platform.triage_alert(alert_id, "explode", "alice")
        with self.assertRaises(ValidationError):
            self.platform.triage_alert("alr-missing", "resolve", "alice")

    def test_vulnerability_prioritization(self):
        asset = self.platform.add_asset(name="Web", hostname="web-01",
                                        ip_address="10.0.0.20",
                                        criticality=5, internet_facing=True)
        self.platform.add_vulnerability(
            title="Minor issue", asset_id=asset.id, cvss=3.0)
        self.platform.add_vulnerability(
            title="Critical RCE", asset_id=asset.id, cve="CVE-2024-1111",
            cvss=9.8, exploit_probability=0.95, known_exploited=True)
        rows = self.platform.prioritized_vulnerabilities()
        self.assertEqual(rows[0]["title"], "Critical RCE")
        self.assertGreater(rows[0]["priority"], rows[1]["priority"])

    def test_search_across_collections(self):
        self.platform.add_asset(name="Payments DB", hostname="pay-db",
                                ip_address="10.0.0.30")
        self.platform.add_indicator("ip", "203.0.113.200")
        found = self.platform.search("pay")
        self.assertEqual(len(found["assets"]), 1)
        found = self.platform.search("203.0.113.200")
        self.assertEqual(len(found["indicators"]), 1)

    def test_users_login_and_permissions(self):
        self.platform.register_user("alice", "a-long-password",
                                    role="admin", email="a@example.com")
        session = self.platform.login("alice", "a-long-password")
        self.assertIn("token", session)
        self.assertEqual(session["user"]["role"], "admin")
        with self.assertRaises(ValidationError):
            self.platform.login("alice", "wrong-password")

    def test_playbook_run_via_api(self):
        incident = self.platform.create_incident(
            "Malware outbreak", "critical",
            description="malware on multiple hosts")
        recommended = self.platform.recommend_playbooks(incident.id)
        self.assertTrue(recommended)
        run = self.platform.run_playbook(recommended[0]["id"],
                                         incident.id, "alice")
        status = self.platform.complete_playbook_step(
            run["run_id"], 0, "alice", note="isolated")
        self.assertEqual(status["done"], 1)

    def test_persistence_round_trip(self):
        self.platform.add_asset(name="VPN", hostname="vpn-gateway",
                                ip_address="10.0.0.10")
        self.platform.ingest_batch(demo_events())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            self.platform.save(path)
            restored = SOCPlatform(SOCConfig(organization="Test Org"))
            self.assertTrue(restored.load(path))
            self.assertEqual(restored.store.counts(),
                             self.platform.store.counts())
            self.assertTrue(restored.health()["audit_chain"]["valid"])
            self.assertFalse(restored.load(Path(tmp) / "missing.json"))

    def test_health(self):
        health = self.platform.health()
        self.assertEqual(health["status"], "ok")
        self.assertGreater(health["rules_enabled"], 0)


class TestConfigAndCLI(unittest.TestCase):
    def test_config_validation(self):
        with self.assertRaises(ValidationError):
            Config(correlation_min_alerts=1).validate()

    def test_config_round_trip(self):
        config = Config(organization="Acme", brute_force_threshold=9)
        clone = Config.from_dict(config.to_dict())
        self.assertEqual(clone.organization, "Acme")
        self.assertEqual(clone.brute_force_threshold, 9)
        self.assertEqual(clone.sla.target_minutes("critical"), 30)

    def test_cli_demo_and_rules(self):
        self.assertEqual(main(["demo"]), 0)
        self.assertEqual(main(["rules"]), 0)
        self.assertEqual(main(["health"]), 0)

    def test_cli_ingest_dashboard_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "state.json"
            events = Path(tmp) / "events.jsonl"
            events.write_text("\n".join(
                json.dumps(e) for e in demo_events()), encoding="utf-8")
            self.assertEqual(main(["--data", str(data), "ingest",
                                   str(events)]), 0)
            self.assertTrue(data.exists())
            self.assertEqual(main(["--data", str(data), "dashboard"]), 0)
            self.assertEqual(main(["--data", str(data), "alerts"]), 0)
            self.assertEqual(main(["--data", str(data), "incidents"]), 0)
            output = Path(tmp) / "report.md"
            self.assertEqual(main(["--data", str(data), "report",
                                   "--output", str(output)]), 0)
            self.assertIn("SOC Executive Report",
                          output.read_text(encoding="utf-8"))

    def test_cli_bad_file_returns_error_code(self):
        self.assertEqual(main(["ingest", "/nonexistent/events.jsonl"]), 2)


if __name__ == "__main__":
    unittest.main()
