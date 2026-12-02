"""End-to-end CLI tests: run the real entry point against fixtures."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from log_audit.cli import main

ROOT = os.path.join(os.path.dirname(__file__), "..")
AUTH_LOG = os.path.join(ROOT, "examples", "sample-auth.log")
WEB_LOG = os.path.join(ROOT, "examples", "sample-web-access.log")
CONFIG = os.path.join(ROOT, "examples", "config.json")


def run_cli(argv):
    """Run main() capturing stdout; returns (exit_code, stdout)."""
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code = main(argv)
    return code, buffer.getvalue()


class TestCli(unittest.TestCase):
    def test_terminal_output_finds_brute_force(self):
        code, out = run_cli([AUTH_LOG, "--year", "2026", "--config", CONFIG,
                             "--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertIn("SSH brute force", out)
        self.assertIn("CRITICAL", out)

    def test_default_fail_on_high_exits_1(self):
        code, _ = run_cli([AUTH_LOG, "--year", "2026", "--config", CONFIG])
        self.assertEqual(code, 1)

    def test_json_output_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "report.json")
            code, _ = run_cli([AUTH_LOG, "--year", "2026", "--config", CONFIG,
                               "--format", "json", "--output", out_path,
                               "--fail-on", "never"])
            self.assertEqual(code, 0)
            payload = json.loads(Path(out_path).read_text())
            self.assertEqual(payload["tool"], "log-audit")
            self.assertGreater(payload["summary"]["findings"], 0)
            rules = {f["rule"] for f in payload["findings"]}
            self.assertIn("brute_force", rules)
            self.assertIn("success_after_failures", rules)

    def test_markdown_output(self):
        code, out = run_cli([AUTH_LOG, "--year", "2026", "--config", CONFIG,
                             "--format", "markdown", "--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertIn("# log-audit report", out)
        self.assertIn("SSH brute force", out)

    def test_web_log_audit(self):
        code, out = run_cli([WEB_LOG, "--config", CONFIG,
                             "--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertIn("sqlmap", out)

    def test_multiple_log_files(self):
        code, out = run_cli([AUTH_LOG, WEB_LOG, "--year", "2026",
                             "--config", CONFIG, "--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertIn("SSH brute force", out)
        self.assertIn("sqlmap", out)

    def test_since_filters_old_events(self):
        # All fixture events are 2026-11-30; a --since after them = clean.
        code, out = run_cli([AUTH_LOG, "--year", "2026", "--config", CONFIG,
                             "--since", "2026-12-01T00:00:00",
                             "--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertIn("No suspicious activity detected", out)

    def test_state_file_suppresses_repeat_new_ip(self):
        # The sample web log has one benign IP (198.51.100.23, only a
        # plain GET /admin) and one attacker IP (203.0.113.45, scanner
        # user-agent + sensitive paths). The benign IP is recorded as
        # known after its first run; the attacker IP is not, so it keeps
        # being flagged new_ip until it is allowlisted.
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "state.json")
            _, out1 = run_cli([WEB_LOG, "--config", CONFIG,
                               "--state-file", state, "--fail-on", "never"])
            self.assertIn("First-seen source IP 198.51.100.23", out1)
            self.assertIn("First-seen source IP 203.0.113.45", out1)
            _, out2 = run_cli([WEB_LOG, "--config", CONFIG,
                               "--state-file", state, "--fail-on", "never"])
            self.assertNotIn("First-seen source IP 198.51.100.23", out2)
            self.assertIn("First-seen source IP 203.0.113.45", out2)

    def test_state_file_does_not_launder_attacker_ips(self):
        """An IP that triggered a finding is never recorded as known, so
        it keeps being flagged new_ip on every run; a benign IP is
        flagged only on its first run."""
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as handle:
                for minute in range(6):
                    handle.write(
                        "Nov 30 10:00:0%d web01 sshd[1]: Failed password "
                        "for root from 203.0.113.9 port 22 ssh2\n" % minute)
                handle.write(
                    "Nov 30 09:02:11 web01 sshd[2]: Accepted password for "
                    "alice from 192.0.2.5 port 22 ssh2\n")
            state = os.path.join(tmp, "state.json")

            def new_ip_addresses(argv):
                _, out = run_cli(argv)
                data = json.loads(out)
                return {f["ip"] for f in data["findings"]
                        if f["rule"] == "new_ip"}

            argv = [log, "--state-file", state, "--format", "json",
                    "--year", "2026", "--fail-on", "never"]
            first = new_ip_addresses(argv)
            self.assertEqual(first, {"203.0.113.9", "192.0.2.5"})
            second = new_ip_addresses(argv)
            # The brute-force IP is still new; the benign login is not.
            self.assertEqual(second, {"203.0.113.9"})
            with open(state, encoding="utf-8") as handle:
                saved = json.load(handle)
            self.assertIn("192.0.2.5", saved)
            self.assertNotIn("203.0.113.9", saved)

    def test_missing_file_exits_2(self):
        code, _ = run_cli(["/tmp/no-such-log-audit-file.log"])
        self.assertEqual(code, 2)

    def test_missing_config_exits_2(self):
        code, _ = run_cli([AUTH_LOG, "--config", "/tmp/no-such-config.json"])
        self.assertEqual(code, 2)

    def test_clean_log_exits_0(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log",
                                        delete=False) as handle:
            handle.write(
                "Nov 30 09:02:11 web01 sshd[1011]: Accepted password for "
                "lavish from 192.0.2.10 port 51234 ssh2\n")
            path = handle.name
        try:
            code, out = run_cli([path, "--year", "2026", "--config", CONFIG])
            self.assertEqual(code, 0)
            self.assertIn("No suspicious activity detected", out)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
