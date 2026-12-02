"""Tests for log parsers: auth logs, sudo lines, web access logs."""

import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from log_audit.parsers import (
    parse_auth_line,
    parse_file,
    parse_line,
    parse_lines,
    parse_syslog_timestamp,
    parse_web_line,
    parse_web_timestamp,
)

AUTH_FAILED = (
    "Nov 30 10:01:02 web01 sshd[1101]: Failed password for root "
    "from 203.0.113.45 port 4444 ssh2"
)
AUTH_FAILED_INVALID = (
    "Nov 30 10:01:31 web01 sshd[1105]: Failed password for invalid user "
    "ubuntu from 203.0.113.45 port 4448 ssh2"
)
AUTH_ACCEPTED = (
    "Nov 30 09:02:11 web01 sshd[1011]: Accepted password for lavish "
    "from 192.0.2.10 port 51234 ssh2"
)
AUTH_ACCEPTED_KEY = (
    "Nov 30 09:15:40 web01 sshd[1042]: Accepted publickey for deploy "
    "from 192.0.2.10 port 51240 ssh2"
)
SUDO_LINE = (
    "Nov 30 09:20:03 web01 sudo: lavish : TTY=pts/0 ; PWD=/home/lavish ; "
    "USER=root ; COMMAND=/usr/bin/systemctl restart nginx"
)
SUDO_AUTH_FAIL = (
    "Nov 30 14:45:22 web01 sudo: pam_unix(sudo:auth): authentication "
    "failure; logname=lavish uid=1000 euid=0 tty=/dev/pts/1 ruser=lavish "
    "rhost= user=lavish"
)
WEB_COMBINED = (
    '203.0.113.45 - - [30/Nov/2026:10:05:12 +0000] "GET /products?id=1 '
    'HTTP/1.1" 500 312 "-" "sqlmap/1.7.2#stable (https://sqlmap.org)"'
)
WEB_COMMON = (
    '192.0.2.10 - - [30/Nov/2026:09:02:11 +0000] "GET /dashboard HTTP/1.1" '
    "200 8432"
)


class TestSyslogTimestamp(unittest.TestCase):
    def test_valid_month(self):
        self.assertEqual(
            parse_syslog_timestamp("Nov", "30", "10:01:02", year=2026),
            datetime(2026, 11, 30, 10, 1, 2))

    def test_unknown_month_returns_none(self):
        self.assertIsNone(parse_syslog_timestamp("Xxx", "30", "10:01:02",
                                                 year=2026))

    def test_single_digit_day(self):
        self.assertEqual(
            parse_syslog_timestamp("Mar", "5", "00:00:01", year=2026),
            datetime(2026, 3, 5, 0, 0, 1))

    def test_impossible_day_returns_none_instead_of_crashing(self):
        # Day 32 / 99 and Feb 30 are not real calendar days: a corrupt or
        # hostile log line used to raise ValueError and kill the run.
        self.assertIsNone(
            parse_syslog_timestamp("Nov", "32", "10:01:02", year=2026))
        self.assertIsNone(
            parse_syslog_timestamp("Nov", "99", "10:01:02", year=2026))
        self.assertIsNone(
            parse_syslog_timestamp("Feb", "30", "10:01:02", year=2026))

    def test_impossible_time_returns_none(self):
        self.assertIsNone(
            parse_syslog_timestamp("Nov", "30", "25:99:99", year=2026))


class TestAuthParser(unittest.TestCase):
    def test_failed_password(self):
        event = parse_auth_line(AUTH_FAILED, year=2026)
        self.assertIsNotNone(event)
        self.assertEqual(event.kind, "ssh_failed")
        self.assertEqual(event.user, "root")
        self.assertEqual(event.ip, "203.0.113.45")
        self.assertEqual(event.timestamp, datetime(2026, 11, 30, 10, 1, 2))

    def test_failed_invalid_user(self):
        event = parse_auth_line(AUTH_FAILED_INVALID, year=2026)
        self.assertIsNotNone(event)
        self.assertEqual(event.kind, "ssh_failed")
        self.assertEqual(event.user, "ubuntu")

    def test_accepted_password(self):
        event = parse_auth_line(AUTH_ACCEPTED, year=2026)
        self.assertIsNotNone(event)
        self.assertEqual(event.kind, "ssh_accepted")
        self.assertEqual(event.user, "lavish")
        self.assertEqual(event.ip, "192.0.2.10")

    def test_accepted_publickey(self):
        event = parse_auth_line(AUTH_ACCEPTED_KEY, year=2026)
        self.assertIsNotNone(event)
        self.assertEqual(event.kind, "ssh_accepted")
        self.assertEqual(event.user, "deploy")

    def test_sudo_line(self):
        event = parse_auth_line(SUDO_LINE, year=2026)
        self.assertIsNotNone(event)
        self.assertEqual(event.kind, "sudo")
        self.assertEqual(event.user, "lavish")
        self.assertEqual(event.extra["target_user"], "root")
        self.assertEqual(event.extra["command"],
                         "/usr/bin/systemctl restart nginx")

    def test_sudo_auth_failure(self):
        event = parse_auth_line(SUDO_AUTH_FAIL, year=2026)
        self.assertIsNotNone(event)
        self.assertEqual(event.kind, "sudo_failed")
        self.assertEqual(event.user, "lavish")

    def test_unrecognised_line_returns_none(self):
        self.assertIsNone(parse_auth_line(
            "Nov 30 09:02:11 web01 sshd[1011]: pam_unix(sshd:session): "
            "session opened for user lavish by (uid=0)", year=2026))
        self.assertIsNone(parse_auth_line("not a log line at all", year=2026))
        self.assertIsNone(parse_auth_line("", year=2026))


class TestWebParser(unittest.TestCase):
    def test_combined_format(self):
        event = parse_web_line(WEB_COMBINED)
        self.assertIsNotNone(event)
        self.assertEqual(event.kind, "web")
        self.assertEqual(event.ip, "203.0.113.45")
        self.assertEqual(event.timestamp, datetime(2026, 11, 30, 10, 5, 12))
        self.assertEqual(event.extra["method"], "GET")
        self.assertEqual(event.extra["path"], "/products?id=1")
        self.assertEqual(event.extra["status"], 500)
        self.assertEqual(event.extra["size"], 312)
        self.assertIn("sqlmap", event.extra["user_agent"])

    def test_common_format_without_referrer_or_ua(self):
        event = parse_web_line(WEB_COMMON)
        self.assertIsNotNone(event)
        self.assertEqual(event.kind, "web")
        self.assertEqual(event.extra["status"], 200)
        self.assertEqual(event.extra["user_agent"], "")

    def test_dash_size_is_none(self):
        event = parse_web_line(
            '203.0.113.45 - - [30/Nov/2026:10:05:12 +0000] "GET /x HTTP/1.1" '
            '404 -')
        self.assertIsNotNone(event)
        self.assertIsNone(event.extra["size"])

    def test_bad_line_returns_none(self):
        self.assertIsNone(parse_web_line("garbage line"))
        self.assertIsNone(parse_web_line(""))

    def test_non_numeric_size_returns_none_instead_of_crashing(self):
        # A corrupt size field used to raise ValueError in int(size) and
        # kill the run; the line is now skipped like any unrecognised one.
        self.assertIsNone(parse_web_line(
            '203.0.113.45 - - [30/Nov/2026:10:05:12 +0000] "GET /x HTTP/1.1" '
            '200 abc'))
        # ...and a bad size among good lines does not stop the good ones.
        events = parse_lines([
            '203.0.113.45 - - [30/Nov/2026:10:05:12 +0000] "GET /x HTTP/1.1" '
            '200 abc',
            WEB_COMMON,
        ])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].extra["size"], 8432)

    def test_bad_timestamp_returns_none(self):
        self.assertIsNone(parse_web_timestamp("not-a-date"))


class TestParseHelpers(unittest.TestCase):
    def test_parse_line_auto_detects_web(self):
        self.assertEqual(parse_line(WEB_COMBINED).kind, "web")

    def test_parse_line_auto_detects_auth(self):
        self.assertEqual(parse_line(AUTH_FAILED, year=2026).kind, "ssh_failed")

    def test_parse_lines_skips_unrecognised(self):
        events = parse_lines([AUTH_FAILED, "garbage", AUTH_ACCEPTED, ""],
                             year=2026)
        self.assertEqual(len(events), 2)
        self.assertEqual([e.kind for e in events],
                         ["ssh_failed", "ssh_accepted"])

    def test_parse_file_example_auth(self):
        path = os.path.join(os.path.dirname(__file__), "..", "examples",
                            "sample-auth.log")
        events = parse_file(path, year=2026)
        kinds = {e.kind for e in events}
        self.assertIn("ssh_failed", kinds)
        self.assertIn("ssh_accepted", kinds)
        self.assertIn("sudo", kinds)
        self.assertIn("sudo_failed", kinds)
        self.assertGreater(len(events), 10)

    def test_parse_file_example_web(self):
        path = os.path.join(os.path.dirname(__file__), "..", "examples",
                            "sample-web-access.log")
        events = parse_file(path, year=2026)
        self.assertTrue(all(e.kind == "web" for e in events))
        self.assertGreater(len(events), 5)


if __name__ == "__main__":
    unittest.main()
