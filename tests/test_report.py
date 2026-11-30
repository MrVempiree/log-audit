"""Tests for report rendering (terminal, JSON, Markdown)."""

import json
import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from log_audit.models import Finding, LogEvent
from log_audit.report import (
    build_summary,
    render_json,
    render_markdown,
    render_terminal,
)

FINDING = Finding(
    rule="brute_force", severity="high",
    title="SSH brute force from 203.0.113.45",
    description="5 failed SSH logins from 203.0.113.45 within 10 minutes.",
    ip="203.0.113.45", count=5,
    first_seen=datetime(2026, 11, 30, 10, 1, 2),
    last_seen=datetime(2026, 11, 30, 10, 1, 38),
    evidence=["Nov 30 10:01:02 web01 sshd[1101]: Failed password for root "
              "from 203.0.113.45 port 4444 ssh2"],
)

EVENTS = [
    LogEvent(timestamp=datetime(2026, 11, 30, 10, 1, 2), kind="ssh_failed",
             ip="203.0.113.45", user="root", raw="x"),
    LogEvent(timestamp=datetime(2026, 11, 30, 10, 1, 38), kind="ssh_failed",
             ip="203.0.113.45", user="root", raw="y"),
]


class TestSummary(unittest.TestCase):
    def test_summary_counts(self):
        summary = build_summary([FINDING], EVENTS, total_lines=10)
        self.assertEqual(summary["parsed_events"], 2)
        self.assertEqual(summary["unparsed_lines"], 8)
        self.assertEqual(summary["findings"], 1)
        self.assertEqual(summary["by_severity"]["high"], 1)
        self.assertEqual(summary["by_severity"]["critical"], 0)
        self.assertEqual(summary["by_rule"]["brute_force"], 1)
        self.assertEqual(summary["unique_ips"], 1)
        self.assertEqual(summary["time_range"]["first"], "2026-11-30 10:01:02")

    def test_empty_summary(self):
        summary = build_summary([], [], total_lines=0)
        self.assertEqual(summary["findings"], 0)
        self.assertIsNone(summary["time_range"]["first"])


class TestTerminalReport(unittest.TestCase):
    def test_contains_finding_and_evidence(self):
        summary = build_summary([FINDING], EVENTS, total_lines=10)
        text = render_terminal([FINDING], summary)
        self.assertIn("SSH brute force from 203.0.113.45", text)
        self.assertIn("HIGH", text)
        self.assertIn("Failed password for root", text)
        self.assertIn("high=1", text)

    def test_empty_report_says_clean(self):
        summary = build_summary([], [], total_lines=0)
        text = render_terminal([], summary)
        self.assertIn("No suspicious activity detected", text)


class TestJsonReport(unittest.TestCase):
    def test_json_is_valid_and_complete(self):
        summary = build_summary([FINDING], EVENTS, total_lines=10)
        payload = json.loads(render_json([FINDING], summary))
        self.assertEqual(payload["tool"], "log-audit")
        self.assertEqual(len(payload["findings"]), 1)
        self.assertEqual(payload["findings"][0]["rule"], "brute_force")
        self.assertEqual(payload["findings"][0]["severity"], "high")
        self.assertEqual(payload["findings"][0]["first_seen"],
                         "2026-11-30 10:01:02")
        self.assertEqual(payload["summary"]["findings"], 1)

    def test_empty_json(self):
        summary = build_summary([], [], total_lines=0)
        payload = json.loads(render_json([], summary))
        self.assertEqual(payload["findings"], [])


class TestMarkdownReport(unittest.TestCase):
    def test_contains_finding(self):
        summary = build_summary([FINDING], EVENTS, total_lines=10)
        text = render_markdown([FINDING], summary)
        self.assertIn("# log-audit report", text)
        self.assertIn("SSH brute force from 203.0.113.45", text)
        self.assertIn("Failed password for root", text)
        self.assertIn("| High findings | 1 |", text)

    def test_empty_markdown(self):
        summary = build_summary([], [], total_lines=0)
        text = render_markdown([], summary)
        self.assertIn("No suspicious activity detected", text)


class TestFindingModel(unittest.TestCase):
    def test_invalid_severity_rejected(self):
        with self.assertRaises(ValueError):
            Finding(rule="x", severity="extreme", title="t", description="d")

    def test_to_dict_round_trip(self):
        data = FINDING.to_dict()
        self.assertEqual(data["ip"], "203.0.113.45")
        self.assertEqual(data["count"], 5)
        self.assertEqual(data["evidence"][0], FINDING.evidence[0])


if __name__ == "__main__":
    unittest.main()
