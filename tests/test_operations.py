import unittest
from datetime import timedelta

from soc_platform.alerts import AlertManager
from soc_platform.assets import AssetManager
from soc_platform.audit import AuditLog
from soc_platform.auth import (AuthService, has_permission, hash_password,
                               verify_password)
from soc_platform.incidents import IncidentManager
from soc_platform.models import Alert, IncidentStatus, Severity, utcnow
from soc_platform.playbooks import PlaybookEngine, builtin_playbooks
from soc_platform.threat_intel import ThreatIntel
from soc_platform.validation import ValidationError
from soc_platform.vulnerability import (VulnerabilityManager, estimate_cvss,
                                        parse_cvss_vector,
                                        severity_from_cvss)


class TestIncidents(unittest.TestCase):
    def setUp(self):
        self.mgr = IncidentManager()
        self.incident = self.mgr.create("Breach", Severity.HIGH)

    def test_lifecycle_happy_path(self):
        for status in (IncidentStatus.TRIAGED, IncidentStatus.INVESTIGATING,
                       IncidentStatus.CONTAINED, IncidentStatus.ERADICATED,
                       IncidentStatus.RECOVERED):
            self.mgr.transition(self.incident, status, "alice")
        self.mgr.transition(self.incident, IncidentStatus.CLOSED, "alice",
                            resolution="Contained and rebuilt")
        self.assertIsNotNone(self.incident.closed_at)
        self.assertGreaterEqual(len(self.incident.timeline), 7)

    def test_illegal_transition_rejected(self):
        with self.assertRaises(ValidationError):
            self.mgr.transition(self.incident, IncidentStatus.RECOVERED,
                                "alice")

    def test_close_requires_resolution(self):
        with self.assertRaises(ValidationError):
            self.mgr.transition(self.incident, IncidentStatus.CLOSED, "alice")

    def test_escalation_and_ceiling(self):
        self.mgr.escalate(self.incident, "alice")
        self.assertIs(self.incident.severity, Severity.CRITICAL)
        with self.assertRaises(ValidationError):
            self.mgr.escalate(self.incident, "alice")

    def test_sla_breach_detection(self):
        self.incident.created_at = utcnow() - timedelta(hours=5)
        state = self.mgr.sla_state(self.incident)
        self.assertTrue(state["breached"])
        self.assertEqual(state["target_minutes"], 120)


class TestAlerts(unittest.TestCase):
    def setUp(self):
        self.mgr = AlertManager()
        self.alert = Alert(title="Brute force", severity=Severity.HIGH,
                           rule_id="RULE-001", src_ip="1.2.3.4")

    def test_acknowledge_then_resolve(self):
        self.mgr.acknowledge(self.alert)
        with self.assertRaises(ValidationError):
            self.mgr.acknowledge(self.alert)
        self.mgr.resolve(self.alert, false_positive=True)
        self.assertEqual(self.alert.status.value, "false_positive")

    def test_suppression_rule(self):
        self.mgr.add_suppression(rule_id="RULE-001", src_ip="1.2.3.4",
                                 hours=1)
        self.assertTrue(self.mgr.is_suppressed(self.alert))
        other = Alert(title="x", severity=Severity.LOW, rule_id="RULE-002",
                      src_ip="1.2.3.4")
        self.assertFalse(self.mgr.is_suppressed(other))

    def test_duplicate_detection(self):
        clone = Alert(title="Brute force", severity=Severity.HIGH,
                      rule_id="RULE-001", src_ip="1.2.3.4")
        self.assertTrue(self.mgr.is_duplicate(clone, [self.alert]))

    def test_priority_ordering(self):
        low = Alert(title="low", severity=Severity.LOW)
        ordered = self.mgr.sort_by_priority([low, self.alert])
        self.assertIs(ordered[0], self.alert)

    def test_filter_by_query(self):
        found = self.mgr.filter_alerts([self.alert], query="brute")
        self.assertEqual(len(found), 1)
        self.assertEqual(self.mgr.filter_alerts([self.alert], query="zzz"),
                         [])


class TestAssetsAndIntel(unittest.TestCase):
    def test_asset_creation_validation(self):
        mgr = AssetManager()
        asset = mgr.create(name="DB", hostname="DB-01", ip_address="10.0.0.5",
                           asset_type="database", criticality=5)
        self.assertEqual(asset.hostname, "db-01")
        with self.assertRaises(ValidationError):
            mgr.create(name="X", criticality=9)
        with self.assertRaises(ValidationError):
            mgr.create(name="X", asset_type="spaceship")

    def test_exposure_score(self):
        mgr = AssetManager()
        asset = mgr.create(name="Web", criticality=5, internet_facing=True)
        self.assertGreater(mgr.exposure_score(asset, open_vulns=4), 70)

    def test_intel_matching_and_parent_domain(self):
        from soc_platform.events import normalize_event
        intel = ThreatIntel()
        intel.add("domain", "evil.example.com", confidence=90)
        intel.add("ip", "203.0.113.8")
        event = normalize_event({"domain": "cdn.evil.example.com",
                                 "src_ip": "203.0.113.8"})
        matches = intel.match_event(event)
        self.assertEqual(len(matches), 2)

    def test_intel_dedupe_and_expiry(self):
        intel = ThreatIntel()
        first = intel.add("ip", "203.0.113.8", confidence=50)
        second = intel.add("ip", "203.0.113.8", confidence=90)
        self.assertIs(first, second)
        self.assertEqual(first.confidence, 90)
        intel.add("ip", "203.0.113.9", ttl_days=-1)
        self.assertEqual(intel.purge_expired(), 1)

    def test_feed_import_skips_bad_rows(self):
        intel = ThreatIntel()
        result = intel.import_feed([
            {"type": "ip", "value": "203.0.113.1"},
            {"type": "ip", "value": "bogus"},
            {"type": "domain", "value": "bad.example.com"}])
        self.assertEqual(result, {"added": 2, "skipped": 1})


class TestVulnerability(unittest.TestCase):
    def test_cvss_vector_parsing_and_estimate(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        self.assertEqual(parse_cvss_vector(vector)["AV"], "N")
        self.assertGreaterEqual(estimate_cvss(vector), 9.0)
        with self.assertRaises(ValidationError):
            parse_cvss_vector("CVSS:3.1/AV:N")

    def test_severity_bands(self):
        self.assertIs(severity_from_cvss(9.8), Severity.CRITICAL)
        self.assertIs(severity_from_cvss(5.0), Severity.MEDIUM)
        self.assertIs(severity_from_cvss(0), Severity.INFO)

    def test_priority_and_overdue(self):
        mgr = VulnerabilityManager()
        vuln = mgr.create("RCE", "ast-1", cve="CVE-2024-9999", cvss=9.8,
                          exploit_probability=0.9, known_exploited=True)
        self.assertGreater(mgr.priority_score(vuln, 5, True), 90)
        vuln.discovered_at = utcnow() - timedelta(days=30)
        self.assertTrue(mgr.is_overdue(vuln))
        mgr.set_status(vuln, "remediated")
        self.assertFalse(mgr.is_overdue(vuln))
        self.assertIsNotNone(vuln.remediated_at)


class TestPlaybooksAuthAudit(unittest.TestCase):
    def test_playbook_recommend_and_run(self):
        engine = PlaybookEngine(builtin_playbooks())
        mgr = IncidentManager()
        incident = mgr.create("Brute force against VPN", Severity.HIGH,
                              description="brute_force activity")
        recommended = engine.recommend(incident)
        self.assertTrue(any("Brute" in p.name for p in recommended))
        run = engine.start(recommended[0].id, incident.id, "alice")
        for index in range(len(recommended[0].steps)):
            engine.complete_step(run.id, index, "alice")
        status = engine.run_status(run.id)
        self.assertTrue(status["complete"])
        self.assertEqual(status["percent"], 100.0)

    def test_password_hashing_round_trip(self):
        stored = hash_password("correct horse battery")
        self.assertTrue(verify_password("correct horse battery", stored))
        self.assertFalse(verify_password("wrong password here", stored))
        with self.assertRaises(ValidationError):
            hash_password("short")

    def test_roles_and_sessions(self):
        auth = AuthService()
        user = auth.register("alice", "a-long-password", role="analyst",
                             email="alice@example.com")
        self.assertTrue(has_permission("analyst", "triage"))
        self.assertFalse(has_permission("analyst", "manage_users"))
        token = auth.create_session(user)
        self.assertIs(auth.resolve_session(token), user)
        auth.revoke_session(token)
        self.assertIsNone(auth.resolve_session(token))
        with self.assertRaises(ValidationError):
            auth.authenticate("alice", "not the password")

    def test_audit_chain_verification_and_tamper(self):
        log = AuditLog()
        log.record("alice", "incident.create", "inc-1")
        log.record("bob", "incident.assign", "inc-1")
        self.assertTrue(log.verify()["valid"])
        log.entries[0]["actor"] = "mallory"
        result = log.verify()
        self.assertFalse(result["valid"])
        self.assertEqual(result["broken_at"], 1)


if __name__ == "__main__":
    unittest.main()
