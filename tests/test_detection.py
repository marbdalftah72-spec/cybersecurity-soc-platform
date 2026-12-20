import unittest
from datetime import timedelta

from soc_platform.correlation import correlate, risk_score
from soc_platform.detection import (Condition, DetectionEngine, Rule,
                                    builtin_rules)
from soc_platform.events import normalize_event
from soc_platform.models import Alert, Severity, utcnow
from soc_platform.validation import ValidationError


def make_event(**fields):
    base = {"source": "test", "event_type": "login", "outcome": "failure",
            "src_ip": "203.0.113.5"}
    base.update(fields)
    return normalize_event(base)


class TestConditions(unittest.TestCase):
    def test_eq_case_insensitive(self):
        self.assertTrue(Condition("outcome", "eq", "FAILURE")
                        .matches(make_event()))

    def test_contains_and_regex(self):
        event = make_event(process="powershell.exe -enc abc")
        self.assertTrue(Condition("process", "contains", "powershell")
                        .matches(event))
        self.assertTrue(Condition("process", "regex", r"-enc")
                        .matches(event))

    def test_numeric_operators(self):
        event = make_event(bytes_out=1000)
        self.assertTrue(Condition("bytes_out", "gte", 1000).matches(event))
        self.assertFalse(Condition("bytes_out", "gt", 1000).matches(event))

    def test_in_and_exists(self):
        event = make_event(file_hash="a" * 64)
        self.assertTrue(Condition("event_type", "in", ["login", "dns"])
                        .matches(event))
        self.assertTrue(Condition("file_hash", "exists").matches(event))
        self.assertFalse(Condition("domain", "exists").matches(event))

    def test_unknown_operator_rejected(self):
        with self.assertRaises(ValidationError):
            Condition("x", "approx", 1)


class TestEngine(unittest.TestCase):
    def setUp(self):
        self.engine = DetectionEngine(builtin_rules())

    def test_builtin_pack_loaded(self):
        coverage = self.engine.coverage()
        self.assertEqual(coverage["rules"], 10)
        self.assertGreaterEqual(coverage["tactic_count"], 6)

    def test_single_event_rule_fires(self):
        alerts = self.engine.evaluate(
            make_event(event_type="privilege_escalation", outcome="success"))
        self.assertEqual([a.rule_id for a in alerts], ["RULE-004"])
        self.assertIs(alerts[0].severity, Severity.CRITICAL)

    def test_threshold_rule_needs_burst(self):
        few = [make_event() for _ in range(3)]
        many = [make_event() for _ in range(6)]
        self.assertEqual(
            [a for a in self.engine.evaluate_batch(few)
             if a.rule_id == "RULE-001"], [])
        alerts = [a for a in self.engine.evaluate_batch(many)
                  if a.rule_id == "RULE-001"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(len(alerts[0].event_ids), 6)

    def test_threshold_groups_by_source(self):
        events = [make_event(src_ip=f"203.0.113.{i}") for i in range(8)]
        alerts = [a for a in self.engine.evaluate_batch(events)
                  if a.rule_id == "RULE-001"]
        self.assertEqual(alerts, [])

    def test_exfiltration_rule(self):
        alerts = self.engine.evaluate(
            make_event(event_type="network", outcome="success",
                       bytes_out=80_000_000))
        self.assertIn("RULE-005", [a.rule_id for a in alerts])

    def test_disabled_rule_does_not_fire(self):
        self.engine.set_enabled("RULE-004", False)
        alerts = self.engine.evaluate(
            make_event(event_type="privilege_escalation", outcome="success"))
        self.assertEqual(alerts, [])

    def test_custom_rule_from_dict(self):
        self.engine.add_rule(Rule.from_dict({
            "id": "CUSTOM-1", "name": "Root login", "severity": "high",
            "conditions": [{"field": "username", "operator": "eq",
                            "value": "root"},
                           {"field": "outcome", "operator": "eq",
                            "value": "success"}]}))
        alerts = self.engine.evaluate(
            make_event(username="root", outcome="success"))
        self.assertIn("CUSTOM-1", [a.rule_id for a in alerts])

    def test_duplicate_rule_id_rejected(self):
        with self.assertRaises(ValidationError):
            self.engine.add_rule(builtin_rules()[0])


class TestCorrelation(unittest.TestCase):
    def _alert(self, minutes_ago=0, severity=Severity.HIGH, ip="1.2.3.4",
               rule="RULE-001"):
        return Alert(title="t", severity=severity, rule_id=rule, src_ip=ip,
                     created_at=utcnow() - timedelta(minutes=minutes_ago))

    def test_correlates_same_ip(self):
        alerts = [self._alert(i) for i in range(4)]
        groups = correlate(alerts, window_minutes=60, min_alerts=3)
        self.assertEqual(len(groups), 1)
        self.assertGreater(groups[0].score, 100)

    def test_no_correlation_below_minimum(self):
        self.assertEqual(correlate([self._alert()], min_alerts=3), [])

    def test_window_excludes_old_alerts(self):
        alerts = [self._alert(0), self._alert(5), self._alert(500)]
        groups = correlate(alerts, window_minutes=60, min_alerts=3)
        self.assertEqual(groups, [])

    def test_risk_score_bounds(self):
        self.assertEqual(risk_score([]), 0.0)
        score = risk_score([self._alert(severity=Severity.CRITICAL)],
                           asset_criticality=5, internet_facing=True)
        self.assertGreater(score, 80)
        self.assertLessEqual(score, 100)


if __name__ == "__main__":
    unittest.main()
