import unittest
from datetime import datetime, timezone

from soc_platform.events import (deduplicate, normalize_batch,
                                 normalize_event, parse_csv_events,
                                 parse_json_lines, parse_key_value_line)
from soc_platform.models import Severity
from soc_platform.utils import (chunked, format_duration, human_bytes,
                                median, paginate, parse_timestamp, percent)
from soc_platform.validation import (ValidationError, hash_type,
                                     ip_in_cidr, validate_cve, validate_hash,
                                     validate_indicator, validate_ip,
                                     validate_port)


class TestValidation(unittest.TestCase):
    def test_valid_ip_normalized(self):
        self.assertEqual(validate_ip(" 10.0.0.1 "), "10.0.0.1")

    def test_invalid_ip_rejected(self):
        with self.assertRaises(ValidationError):
            validate_ip("999.1.1.1")

    def test_cidr_membership(self):
        self.assertTrue(ip_in_cidr("10.1.2.3", "10.0.0.0/8"))
        self.assertFalse(ip_in_cidr("192.168.1.1", "10.0.0.0/8"))

    def test_port_range(self):
        self.assertEqual(validate_port("443"), 443)
        with self.assertRaises(ValidationError):
            validate_port(70000)

    def test_hash_types(self):
        self.assertEqual(hash_type("a" * 32), "md5")
        self.assertEqual(hash_type("b" * 64), "sha256")
        self.assertIsNone(hash_type("xyz"))
        with self.assertRaises(ValidationError):
            validate_hash("not-a-hash")

    def test_cve_validation(self):
        self.assertEqual(validate_cve("cve-2024-12345"), "CVE-2024-12345")
        with self.assertRaises(ValidationError):
            validate_cve("CVE-24-1")

    def test_indicator_validation_by_type(self):
        self.assertEqual(validate_indicator("domain", "Evil.Example.COM"),
                         "evil.example.com")
        with self.assertRaises(ValidationError):
            validate_indicator("domain", "nodot")
        with self.assertRaises(ValidationError):
            validate_indicator("carrier-pigeon", "x")

    def test_severity_parsing_and_order(self):
        self.assertIs(Severity.parse("HIGH"), Severity.HIGH)
        self.assertIs(Severity.parse("sev1"), Severity.CRITICAL)
        self.assertGreater(Severity.CRITICAL.rank, Severity.LOW.rank)
        with self.assertRaises(ValueError):
            Severity.parse("spicy")

    def test_severity_from_score(self):
        self.assertIs(Severity.from_score(95), Severity.CRITICAL)
        self.assertIs(Severity.from_score(10), Severity.INFO)


class TestEvents(unittest.TestCase):
    def test_alias_mapping(self):
        event = normalize_event({"vendor": "fw", "type": "login",
                                 "source_ip": "1.2.3.4", "user": "alice",
                                 "result": "failed", "dport": 22})
        self.assertEqual(event.source, "fw")
        self.assertEqual(event.src_ip, "1.2.3.4")
        self.assertEqual(event.username, "alice")
        self.assertEqual(event.outcome, "failure")
        self.assertEqual(event.dst_port, 22)

    def test_invalid_ip_in_event_rejected(self):
        with self.assertRaises(ValidationError):
            normalize_event({"src_ip": "not-an-ip"})

    def test_timestamp_parsing(self):
        event = normalize_event({"timestamp": "2026-01-01T10:00:00Z"})
        self.assertEqual(event.timestamp.hour, 10)
        self.assertIsNotNone(event.timestamp.tzinfo)

    def test_batch_collects_errors(self):
        events, errors = normalize_batch(
            [{"source": "a"}, {"src_ip": "bad"}, {"source": "b"}])
        self.assertEqual(len(events), 2)
        self.assertEqual(len(errors), 1)

    def test_key_value_line(self):
        record = parse_key_value_line(
            'src_ip=10.0.0.1 action=login outcome=failure msg="bad password"')
        self.assertEqual(record["src_ip"], "10.0.0.1")
        self.assertEqual(record["msg"], "bad password")

    def test_json_lines(self):
        records = parse_json_lines('{"a": 1}\n\n{"b": 2}\n')
        self.assertEqual(len(records), 2)
        with self.assertRaises(ValidationError):
            parse_json_lines("{broken")

    def test_csv_events(self):
        records = parse_csv_events("source,src_ip\nfw,10.0.0.1\n")
        self.assertEqual(records[0]["src_ip"], "10.0.0.1")

    def test_deduplicate_same_minute(self):
        raw = {"source": "fw", "event_type": "login", "src_ip": "1.1.1.1",
               "timestamp": "2026-01-01T10:00:10Z"}
        events = [normalize_event(raw), normalize_event(raw)]
        self.assertEqual(len(deduplicate(events)), 1)

    def test_event_round_trip(self):
        event = normalize_event({"source": "fw", "severity": "high",
                                 "src_ip": "1.1.1.1"})
        clone = type(event).from_dict(event.to_dict())
        self.assertEqual(clone.id, event.id)
        self.assertIs(clone.severity, Severity.HIGH)


class TestUtils(unittest.TestCase):
    def test_parse_epoch(self):
        parsed = parse_timestamp(0)
        self.assertEqual(parsed, datetime(1970, 1, 1, tzinfo=timezone.utc))

    def test_format_duration(self):
        self.assertEqual(format_duration(90), "1m 30s")
        self.assertEqual(format_duration(90000), "1d 1h")

    def test_human_bytes(self):
        self.assertEqual(human_bytes(512), "512 B")
        self.assertEqual(human_bytes(2048), "2.0 KB")

    def test_paginate(self):
        page = paginate(list(range(25)), page=2, per_page=10)
        self.assertEqual(page["items"], list(range(10, 20)))
        self.assertEqual(page["pages"], 3)

    def test_chunked_and_median_and_percent(self):
        self.assertEqual(chunked([1, 2, 3], 2), [[1, 2], [3]])
        self.assertEqual(median([1, 3, 2]), 2)
        self.assertEqual(percent(1, 4), 25.0)
        self.assertEqual(percent(1, 0), 0.0)


if __name__ == "__main__":
    unittest.main()
