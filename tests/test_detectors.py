"""Tests for every detector rule, with positive and negative cases."""

import os
import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from log_audit.config import DEFAULT_CONFIG, load_config
from log_audit.detectors import Detector
from log_audit.models import LogEvent
from log_audit.parsers import parse_lines

BASE = datetime(2026, 11, 30, 10, 0, 0)


def ssh_failed(ip, user="root", at=None):
    return LogEvent(timestamp=at or BASE, kind="ssh_failed", ip=ip,
                    user=user, raw=f"Failed password for {user} from {ip}")


def ssh_accepted(ip, user="lavish", at=None):
    return LogEvent(timestamp=at or BASE, kind="ssh_accepted", ip=ip,
                    user=user, raw=f"Accepted password for {user} from {ip}")


def sudo(user="lavish", command="/bin/ls", at=None, target="root"):
    return LogEvent(timestamp=at or BASE, kind="sudo", user=user,
                    raw=f"sudo: {user} : USER={target} ; COMMAND={command}",
                    extra={"target_user": target, "command": command})


def web(ip, path="/index.html", ua="Mozilla/5.0", status=200, at=None):
    return LogEvent(timestamp=at or BASE, kind="web", ip=ip, raw=f"GET {path}",
                    extra={"method": "GET", "path": path, "status": status,
                           "user_agent": ua})


def run(events, config=None):
    detector = Detector(config or dict(DEFAULT_CONFIG))
    return detector.run(events)


def by_rule(findings, rule):
    return [f for f in findings if f.rule == rule]


class TestBruteForce(unittest.TestCase):
    def test_five_failures_in_window_fires(self):
        events = [ssh_failed("203.0.113.45", at=BASE + timedelta(minutes=i))
                  for i in range(5)]
        found = by_rule(run(events), "brute_force")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "high")
        self.assertEqual(found[0].count, 5)
        self.assertEqual(len(found[0].evidence), 5)

    def test_four_failures_do_not_fire(self):
        events = [ssh_failed("203.0.113.45", at=BASE + timedelta(minutes=i))
                  for i in range(4)]
        self.assertEqual(by_rule(run(events), "brute_force"), [])

    def test_failures_spread_over_hours_do_not_fire(self):
        events = [ssh_failed("203.0.113.45", at=BASE + timedelta(hours=i))
                  for i in range(5)]
        self.assertEqual(by_rule(run(events), "brute_force"), [])

    def test_custom_threshold(self):
        config = dict(DEFAULT_CONFIG, brute_force_threshold=3)
        events = [ssh_failed("203.0.113.45", at=BASE + timedelta(minutes=i))
                  for i in range(3)]
        self.assertEqual(len(by_rule(run(events, config), "brute_force")), 1)

    def test_allowlisted_ip_is_skipped(self):
        config = dict(DEFAULT_CONFIG, allowlisted_ips=["203.0.113.45"])
        events = [ssh_failed("203.0.113.45", at=BASE + timedelta(minutes=i))
                  for i in range(8)]
        self.assertEqual(by_rule(run(events, config), "brute_force"), [])


class TestCredentialStuffing(unittest.TestCase):
    def test_many_usernames_from_one_ip_fires(self):
        users = ["root", "admin", "test", "guest", "oracle"]
        events = [ssh_failed("203.0.113.99", user=u,
                             at=BASE + timedelta(seconds=i))
                  for i, u in enumerate(users)]
        found = by_rule(run(events), "credential_stuffing")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "high")
        self.assertEqual(len(found[0].extra["users"]), 5)

    def test_same_user_repeated_does_not_fire(self):
        events = [ssh_failed("203.0.113.99", user="root",
                             at=BASE + timedelta(seconds=i)) for i in range(8)]
        self.assertEqual(by_rule(run(events), "credential_stuffing"), [])


class TestSuccessAfterFailures(unittest.TestCase):
    def test_success_after_five_failures_is_critical(self):
        events = [ssh_failed("203.0.113.45", at=BASE + timedelta(minutes=i))
                  for i in range(5)]
        events.append(ssh_accepted("203.0.113.45", at=BASE + timedelta(minutes=6)))
        found = by_rule(run(events), "success_after_failures")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "critical")
        self.assertIn("203.0.113.45", found[0].title)

    def test_success_without_prior_failures_is_clean(self):
        events = [ssh_accepted("203.0.113.45", at=BASE)]
        self.assertEqual(by_rule(run(events), "success_after_failures"), [])

    def test_success_after_only_two_failures_is_clean(self):
        events = [ssh_failed("203.0.113.45", at=BASE),
                  ssh_failed("203.0.113.45", at=BASE + timedelta(minutes=1)),
                  ssh_accepted("203.0.113.45", at=BASE + timedelta(minutes=2))]
        self.assertEqual(by_rule(run(events), "success_after_failures"), [])

    def test_failures_from_another_ip_do_not_count(self):
        events = [ssh_failed("203.0.113.46", at=BASE + timedelta(minutes=i))
                  for i in range(6)]
        events.append(ssh_accepted("203.0.113.45", at=BASE + timedelta(minutes=7)))
        self.assertEqual(by_rule(run(events), "success_after_failures"), [])


class TestOffHours(unittest.TestCase):
    def test_login_at_3am_fires(self):
        events = [ssh_accepted("198.51.100.23",
                               at=datetime(2026, 11, 30, 3, 14, 55))]
        found = by_rule(run(events), "off_hours_access")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "medium")

    def test_daytime_login_is_clean(self):
        events = [ssh_accepted("198.51.100.23",
                               at=datetime(2026, 11, 30, 10, 0, 0))]
        self.assertEqual(by_rule(run(events), "off_hours_access"), [])

    def test_custom_work_hours(self):
        config = dict(DEFAULT_CONFIG, work_hours_start=0, work_hours_end=24)
        events = [ssh_accepted("198.51.100.23",
                               at=datetime(2026, 11, 30, 3, 14, 55))]
        self.assertEqual(by_rule(run(events, config), "off_hours_access"), [])


class TestNewIp(unittest.TestCase):
    def test_unseen_ip_fires(self):
        events = [ssh_accepted("198.51.100.23", at=BASE)]
        found = by_rule(run(events), "new_ip")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "low")

    def test_known_ip_does_not_fire(self):
        detector = Detector(dict(DEFAULT_CONFIG),
                            known_ips={"198.51.100.23"})
        found = by_rule(detector.run([ssh_accepted("198.51.100.23", at=BASE)]),
                        "new_ip")
        self.assertEqual(found, [])

    def test_one_finding_per_new_ip(self):
        events = [ssh_accepted("198.51.100.23", at=BASE),
                  ssh_accepted("198.51.100.23", at=BASE + timedelta(minutes=5)),
                  ssh_accepted("203.0.113.45", at=BASE)]
        self.assertEqual(len(by_rule(run(events), "new_ip")), 2)


class TestPrivilegeEscalation(unittest.TestCase):
    def test_sudo_to_root_fires_medium(self):
        found = by_rule(run([sudo()]), "privilege_escalation")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "medium")

    def test_sudo_to_non_root_is_clean(self):
        found = by_rule(run([sudo(target="deploy")]), "privilege_escalation")
        self.assertEqual(found, [])

    def test_sudo_after_failed_auth_is_high(self):
        events = [LogEvent(timestamp=BASE, kind="sudo_failed", user="lavish",
                           raw="sudo: pam_unix(sudo:auth): authentication failure"),
                  sudo(command="/bin/cat /etc/shadow",
                       at=BASE + timedelta(minutes=1))]
        found = by_rule(run(events), "privilege_escalation")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "high")

    def test_sensitive_command_is_high(self):
        found = by_rule(run([sudo(command="/bin/cat /etc/shadow")]),
                        "privilege_escalation")
        self.assertEqual(found[0].severity, "high")


class TestSuspiciousWeb(unittest.TestCase):
    def test_scanner_user_agent_fires(self):
        found = by_rule(run([web("203.0.113.45", ua="sqlmap/1.7.2")]),
                        "suspicious_user_agent")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "medium")

    def test_normal_browser_ua_is_clean(self):
        found = by_rule(run([web("203.0.113.45",
                                 ua="Mozilla/5.0 Chrome/120.0")]),
                        "suspicious_user_agent")
        self.assertEqual(found, [])

    def test_suspicious_path_404_is_medium(self):
        found = by_rule(run([web("203.0.113.45", path="/.env", status=404)]),
                        "suspicious_path")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "medium")

    def test_suspicious_path_200_is_high(self):
        found = by_rule(run([web("203.0.113.45", path="/wp-login.php",
                                 status=200)]), "suspicious_path")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "high")

    def test_normal_path_is_clean(self):
        found = by_rule(run([web("203.0.113.45", path="/dashboard")]),
                        "suspicious_path")
        self.assertEqual(found, [])


class TestEndToEndFixtures(unittest.TestCase):
    def test_sample_auth_log_produces_expected_findings(self):
        path = os.path.join(os.path.dirname(__file__), "..", "examples",
                            "sample-auth.log")
        events = parse_lines(open(path).read().splitlines(), year=2026)
        # Office IP is allowlisted in the example config.
        config = load_config(os.path.join(os.path.dirname(__file__), "..",
                                          "examples", "config.json"))
        findings = Detector(config).run(events)
        rules = {f.rule for f in findings}
        self.assertIn("brute_force", rules)
        self.assertIn("success_after_failures", rules)
        self.assertIn("credential_stuffing", rules)
        self.assertIn("off_hours_access", rules)
        self.assertIn("privilege_escalation", rules)
        self.assertTrue(any(f.severity == "critical" for f in findings))

    def test_sample_web_log_produces_expected_findings(self):
        path = os.path.join(os.path.dirname(__file__), "..", "examples",
                            "sample-web-access.log")
        events = parse_lines(open(path).read().splitlines(), year=2026)
        findings = Detector(dict(DEFAULT_CONFIG)).run(events)
        rules = {f.rule for f in findings}
        self.assertIn("suspicious_user_agent", rules)
        self.assertIn("suspicious_path", rules)
        self.assertTrue(any(f.severity == "high" for f in findings))

    def test_clean_log_produces_no_findings(self):
        lines = [
            "Nov 30 09:02:11 web01 sshd[1011]: Accepted password for lavish "
            "from 192.0.2.10 port 51234 ssh2",
            "Nov 30 09:20:03 web01 sudo: lavish : TTY=pts/0 ; PWD=/home/lavish "
            "; USER=deploy ; COMMAND=/usr/bin/systemctl status nginx",
        ]
        events = parse_lines(lines, year=2026)
        config = dict(DEFAULT_CONFIG, known_ips=["192.0.2.10"])
        self.assertEqual(Detector(config).run(events), [])


if __name__ == "__main__":
    unittest.main()
