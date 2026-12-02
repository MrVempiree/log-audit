![log-audit banner](banner.svg)

# log-audit

A security audit tool for system, auth and web logs — the kind of check an IT
admin or SOC analyst runs on a Linux server every morning. It reads SSH auth
logs (`/var/log/auth.log`, `/var/log/secure`), sudo logs and web access logs
(Apache/Nginx combined format), and flags the patterns that matter: brute
force, logins that succeed after repeated failures, off-hours access,
first-seen IPs, privilege escalation and suspicious web traffic.

Every finding carries a severity, first/last seen times, a count and the
actual log lines as evidence. Reports come out as terminal text, JSON or
Markdown. **Python standard library only — nothing to install.**

## What it detects

| Rule | Severity | Description |
| --- | --- | --- |
| `brute_force` | High | ≥ N failed SSH logins from one IP inside a short window (default 5 in 10 min) |
| `success_after_failures` | Critical | A login that succeeded after repeated failures from the same IP — possible compromise |
| `credential_stuffing` | High | One IP trying many different usernames |
| `off_hours_access` | Medium | Successful login outside configured working hours (default 06:00–22:00) |
| `new_ip` | Low | A source IP never seen before (tracked across runs with `--state-file`) |
| `privilege_escalation` | Medium / High | `sudo` to root; High when it follows failed auth or touches a sensitive file |
| `suspicious_user_agent` | Medium | Scanner user-agents (sqlmap, nikto, nmap, …) in web logs |
| `suspicious_path` | Medium / High | Probing of sensitive paths (`/.env`, `/.git/`, `wp-login.php`, …); High when it returns HTTP 200 |

## Install

Requires Python 3.11+. No dependencies — standard library only.

```bash
git clone https://github.com/MrVempiree/log-audit.git
cd log-audit
pip install .
```

That installs the `log-audit` command; without installing, run it as
`python3 -m log_audit` from the repo root instead.

## Usage

```bash
# Audit an auth log
python3 -m log_audit /var/log/auth.log

# Audit several logs at once, with a config file
python3 -m log_audit /var/log/auth.log /var/log/nginx/access.log --config examples/config.json

# Only the last 24 hours
python3 -m log_audit /var/log/auth.log --since 24h

# JSON or Markdown report, written to a file
python3 -m log_audit /var/log/auth.log --format json --output report.json
python3 -m log_audit /var/log/auth.log --format markdown --output report.md

# Track first-seen IPs across runs (only genuinely new IPs are flagged).
# An IP that triggers a finding is never recorded as known, so an
# attacker IP keeps being flagged until it is allowlisted.
python3 -m log_audit /var/log/auth.log --state-file ~/.log-audit-state.json

# Exit code: 1 when a finding of at least the given severity exists (default: high)
python3 -m log_audit /var/log/auth.log --fail-on critical
```

### Example output

Running it on the bundled synthetic fixtures:

```bash
python3 -m log_audit examples/sample-auth.log --year 2026 --config examples/config.json
```

```
log-audit — security audit report
==================================

Parsed 21 events from 35 lines (14 unrecognised). 11 finding(s): critical=1, high=4, medium=2, low=4.

[🔴 CRITICAL] Successful login after brute force from 203.0.113.45
  rule: success_after_failures  |  count: 7
  first: 2026-11-30 10:01:02  last: 2026-11-30 10:02:05
  root logged in from 203.0.113.45 after 6 failed attempts in the previous 60 minutes — treat as a possible compromise until proven otherwise.
    > Nov 30 10:01:02 web01 sshd[1101]: Failed password for root from 203.0.113.45 port 4444 ssh2
    > Nov 30 10:02:05 web01 sshd[1110]: Accepted password for root from 203.0.113.45 port 4450 ssh2

[🟠 HIGH] SSH brute force from 203.0.113.45
  rule: brute_force  |  count: 6
  first: 2026-11-30 10:01:02  last: 2026-11-30 10:01:38
  6 failed SSH logins from 203.0.113.45 within 10 minutes (threshold: 5), targeting admin, root, ubuntu.
```

(The fixtures use RFC 5737 documentation IPs — no real user data.)

## Configuration

A JSON file (see [`examples/config.json`](examples/config.json)). Every key
is optional; omitted keys use the built-in default.

```json
{
  "brute_force_threshold": 5,
  "brute_force_window_minutes": 10,
  "success_after_failures_minutes": 60,
  "credential_stuffing_user_threshold": 5,
  "work_hours_start": 6,
  "work_hours_end": 22,
  "allowlisted_ips": ["192.0.2.10"],
  "known_ips": ["192.0.2.10"],
  "extra_suspicious_paths": [],
  "extra_scanner_user_agents": []
}
```

## Project layout

```
log-audit/
├── log_audit/        # package: parsers, detectors, config, report, cli
├── tests/            # unittest suite (parsers, detectors, reports, CLI, config)
├── examples/         # synthetic sample logs + example config
├── .github/workflows/ci.yml
├── banner.svg
├── LICENSE
└── SECURITY.md
```

## Verified status

- **88 tests, 88 passing** — run with `python3 -m pytest -q` on
  2026-12-02 (Python 3.12.3). Coverage: parsers for each log format, every
  detector with positive and negative cases, report generation (terminal /
  JSON / Markdown), config loading, and end-to-end CLI runs against the
  bundled fixtures.
- Tested only on the synthetic fixtures in `examples/` and on unit-test data.
  Real-world logs are messier — unrecognised lines are counted and reported,
  never silently dropped.

## Limitations

- Syslog lines carry no year, so the current year is assumed unless
  `--year` is given.
- This is a batch audit tool, not a real-time monitor: it reads a finished
  log file, it does not tail or block anything. For blocking, pair it with
  fail2ban.
- Findings are heuristics. A "critical" result means "investigate now", not
  "compromise confirmed".

## License

MIT — see [LICENSE](LICENSE).
