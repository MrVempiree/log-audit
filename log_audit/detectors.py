"""Detection rules for log-audit.

Each rule scans the parsed events and returns :class:`Finding` objects
with severity, first/last seen, counts and the raw log lines as evidence.
All thresholds come from the config so an IT admin can tune them to their
own environment.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Dict, List, Optional, Set

from .models import Finding, LogEvent

# Paths / patterns that are almost never legitimate on a normal site.
SUSPICIOUS_PATH_PATTERNS = (
    ".env", "/.git/", "wp-login.php", "wp-admin", "phpmyadmin",
    "admin/login", "/etc/passwd", "..%2f", "../", "union select",
    "or 1=1", "<script", "/.aws/", "/config.php", "shell.php",
)

# User-agents belonging to scanners / attack tools, not browsers.
SCANNER_USER_AGENTS = (
    "sqlmap", "nikto", "nmap", "hydra", "dirbuster", "gobuster",
    "masscan", "wpscan", "nuclei", "acunetix", "nessus", "burp",
)

# Commands whose sudo use deserves a closer look even on its own.
SENSITIVE_COMMANDS = ("/etc/shadow", "/etc/passwd", "visudo", "chmod 777",
                      "chown root", "useradd", "passwd root")


class Detector:
    """Runs every detection rule over a list of parsed events."""

    def __init__(self, config: dict, known_ips: Optional[Set[str]] = None):
        self.config = config
        self.known_ips: Set[str] = set(known_ips or [])
        self.known_ips |= set(config.get("known_ips") or [])
        self.allowlisted: Set[str] = set(config.get("allowlisted_ips") or [])

    # -- helpers ---------------------------------------------------------
    def _is_allowlisted(self, ip: Optional[str]) -> bool:
        return bool(ip) and ip in self.allowlisted

    @staticmethod
    def _evidence(events: List[LogEvent], limit: int = 5) -> List[str]:
        return [event.raw for event in events[:limit]]

    # -- entry point ------------------------------------------------------
    def run(self, events: List[LogEvent]) -> List[Finding]:
        """Run all rules and return findings, most severe first."""
        events = sorted(events, key=lambda e: e.timestamp)
        findings: List[Finding] = []
        findings += self._brute_force(events)
        findings += self._credential_stuffing(events)
        findings += self._success_after_failures(events)
        findings += self._off_hours(events)
        findings += self._new_ips(events)
        findings += self._privilege_escalation(events)
        findings += self._suspicious_web(events)
        findings.sort(key=lambda f: (
            -{"low": 0, "medium": 1, "high": 2, "critical": 3}[f.severity],
            f.rule,
        ))
        return findings

    # -- SSH rules ---------------------------------------------------------
    def _brute_force(self, events: List[LogEvent]) -> List[Finding]:
        """Many failed SSH logins from one IP inside a short window."""
        threshold = int(self.config.get("brute_force_threshold", 5))
        window = timedelta(
            minutes=int(self.config.get("brute_force_window_minutes", 10)))
        by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
        for event in events:
            if event.kind == "ssh_failed" and event.ip \
                    and not self._is_allowlisted(event.ip):
                by_ip[event.ip].append(event)

        findings = []
        for ip, failures in by_ip.items():
            failures.sort(key=lambda e: e.timestamp)
            worst: List[LogEvent] = []
            for i, event in enumerate(failures):
                window_events = [e for e in failures[i:]
                                 if e.timestamp - event.timestamp <= window]
                if len(window_events) > len(worst):
                    worst = window_events
            if len(worst) >= threshold:
                users = sorted({e.user for e in worst if e.user})
                findings.append(Finding(
                    rule="brute_force", severity="high",
                    title=f"SSH brute force from {ip}",
                    description=(
                        f"{len(worst)} failed SSH logins from {ip} within "
                        f"{int(window.total_seconds() // 60)} minutes "
                        f"(threshold: {threshold}), targeting "
                        f"{', '.join(users) or 'unknown users'}."
                    ),
                    ip=ip, count=len(worst),
                    first_seen=worst[0].timestamp,
                    last_seen=worst[-1].timestamp,
                    evidence=self._evidence(worst),
                    extra={"users": users},
                ))
        return findings

    def _credential_stuffing(self, events: List[LogEvent]) -> List[Finding]:
        """One IP trying many different usernames — credential stuffing."""
        threshold = int(self.config.get("credential_stuffing_user_threshold", 5))
        by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
        for event in events:
            if event.kind == "ssh_failed" and event.ip \
                    and not self._is_allowlisted(event.ip):
                by_ip[event.ip].append(event)

        findings = []
        for ip, failures in by_ip.items():
            users = {e.user for e in failures if e.user}
            if len(users) >= threshold:
                findings.append(Finding(
                    rule="credential_stuffing", severity="high",
                    title=f"Possible credential stuffing from {ip}",
                    description=(
                        f"{ip} tried {len(users)} different usernames "
                        f"({', '.join(sorted(users)[:10])}) in "
                        f"{len(failures)} failed SSH logins."
                    ),
                    ip=ip, count=len(failures),
                    first_seen=min(e.timestamp for e in failures),
                    last_seen=max(e.timestamp for e in failures),
                    evidence=self._evidence(sorted(
                        failures, key=lambda e: e.timestamp)),
                    extra={"users": sorted(users)},
                ))
        return findings

    def _success_after_failures(self, events: List[LogEvent]) -> List[Finding]:
        """A login that succeeded after repeated failures from the same IP."""
        threshold = int(self.config.get("brute_force_threshold", 5))
        lookback = timedelta(
            minutes=int(self.config.get("success_after_failures_minutes", 60)))
        failures_by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
        for event in events:
            if event.kind == "ssh_failed" and event.ip:
                failures_by_ip[event.ip].append(event)

        findings = []
        for event in events:
            if event.kind != "ssh_accepted" or not event.ip \
                    or self._is_allowlisted(event.ip):
                continue
            prior = [f for f in failures_by_ip.get(event.ip, [])
                     if f.timestamp <= event.timestamp
                     and event.timestamp - f.timestamp <= lookback]
            if len(prior) >= threshold:
                findings.append(Finding(
                    rule="success_after_failures", severity="critical",
                    title=f"Successful login after brute force from {event.ip}",
                    description=(
                        f"{event.user or 'A user'} logged in from {event.ip} "
                        f"after {len(prior)} failed attempts in the previous "
                        f"{int(lookback.total_seconds() // 60)} minutes — "
                        f"treat as a possible compromise until proven otherwise."
                    ),
                    ip=event.ip, user=event.user, count=len(prior) + 1,
                    first_seen=prior[0].timestamp, last_seen=event.timestamp,
                    evidence=self._evidence(prior) + [event.raw],
                    extra={"failed_attempts": len(prior)},
                ))
        return findings

    def _off_hours(self, events: List[LogEvent]) -> List[Finding]:
        """Successful logins outside the configured working hours."""
        start = int(self.config.get("work_hours_start", 6))
        end = int(self.config.get("work_hours_end", 22))
        findings = []
        for event in events:
            if event.kind != "ssh_accepted" or not event.ip \
                    or self._is_allowlisted(event.ip):
                continue
            hour = event.timestamp.hour
            if hour < start or hour >= end:
                findings.append(Finding(
                    rule="off_hours_access", severity="medium",
                    title=f"Off-hours login by {event.user or 'unknown'} "
                          f"from {event.ip}",
                    description=(
                        f"Successful SSH login at {event.timestamp:%H:%M}, "
                        f"outside working hours {start:02d}:00–{end:02d}:00."
                    ),
                    ip=event.ip, user=event.user,
                    first_seen=event.timestamp, last_seen=event.timestamp,
                    evidence=[event.raw],
                ))
        return findings

    def _new_ips(self, events: List[LogEvent]) -> List[Finding]:
        """Source IPs never seen before (not in known IPs / state file)."""
        seen: Dict[str, LogEvent] = {}
        for event in events:
            if event.ip and not self._is_allowlisted(event.ip) \
                    and event.ip not in self.known_ips:
                seen.setdefault(event.ip, event)
        findings = []
        for ip, event in sorted(seen.items()):
            findings.append(Finding(
                rule="new_ip", severity="low",
                title=f"First-seen source IP {ip}",
                description=(
                    f"{ip} appears in the logs for the first time "
                    f"({event.kind}, user {event.user or 'unknown'}). "
                    f"Verify it belongs to a known host or admin."
                ),
                ip=ip, user=event.user,
                first_seen=event.timestamp, last_seen=event.timestamp,
                evidence=[event.raw],
            ))
        return findings

    # -- sudo rules --------------------------------------------------------
    def _privilege_escalation(self, events: List[LogEvent]) -> List[Finding]:
        """sudo to root — worse when it follows failed authentication."""
        lookback = timedelta(minutes=60)
        failures: List[LogEvent] = [
            e for e in events if e.kind in ("ssh_failed", "sudo_failed")
        ]
        findings = []
        for event in events:
            if event.kind != "sudo":
                continue
            target = event.extra.get("target_user", "")
            if target != "root":
                continue
            command = event.extra.get("command", "")
            recent_failures = [
                f for f in failures
                if f.timestamp <= event.timestamp
                and event.timestamp - f.timestamp <= lookback
                and (f.user == event.user or f.ip is None)
            ]
            sensitive = any(s in command for s in SENSITIVE_COMMANDS)
            if recent_failures or sensitive:
                severity, reason = "high", (
                    "after failed authentication" if recent_failures
                    else "involving a sensitive command"
                )
            else:
                severity, reason = "medium", "routine privilege escalation"
            findings.append(Finding(
                rule="privilege_escalation", severity=severity,
                title=f"sudo to root by {event.user or 'unknown'} ({reason})",
                description=(
                    f"{event.user or 'Unknown user'} ran "
                    f"`{command}` as root"
                    + (f" after {len(recent_failures)} failed "
                       f"authentication attempt(s)" if recent_failures else "")
                    + "."
                ),
                user=event.user,
                first_seen=event.timestamp, last_seen=event.timestamp,
                evidence=[event.raw],
                extra={"command": command,
                       "recent_failures": len(recent_failures)},
            ))
        return findings

    # -- web rules ---------------------------------------------------------
    def _suspicious_web(self, events: List[LogEvent]) -> List[Finding]:
        """Scanner user-agents and probing of sensitive paths in web logs."""
        web_events = [e for e in events if e.kind == "web" and e.ip
                      and not self._is_allowlisted(e.ip)]
        findings: List[Finding] = []

        # Scanner user-agents, grouped per IP + agent.
        by_agent: Dict[tuple, List[LogEvent]] = defaultdict(list)
        for event in web_events:
            ua = (event.extra.get("user_agent") or "").lower()
            for scanner in SCANNER_USER_AGENTS:
                if scanner in ua:
                    by_agent[(event.ip, scanner)].append(event)
                    break
        for (ip, scanner), hits in by_agent.items():
            findings.append(Finding(
                rule="suspicious_user_agent", severity="medium",
                title=f"Scanner user-agent from {ip} ({scanner})",
                description=(
                    f"{len(hits)} request(s) from {ip} used a user-agent "
                    f"belonging to the {scanner} scanner."
                ),
                ip=ip, count=len(hits),
                first_seen=min(e.timestamp for e in hits),
                last_seen=max(e.timestamp for e in hits),
                evidence=self._evidence(sorted(hits, key=lambda e: e.timestamp)),
                extra={"scanner": scanner},
            ))

        # Sensitive / attack paths, grouped per IP + pattern.
        by_path: Dict[tuple, List[LogEvent]] = defaultdict(list)
        for event in web_events:
            path = (event.extra.get("path") or "").lower()
            for pattern in SUSPICIOUS_PATH_PATTERNS:
                if pattern in path:
                    by_path[(event.ip, pattern)].append(event)
                    break
        for (ip, pattern), hits in by_path.items():
            succeeded = [e for e in hits if e.extra.get("status") == 200]
            severity = "high" if succeeded else "medium"
            findings.append(Finding(
                rule="suspicious_path", severity=severity,
                title=f"Suspicious path probed from {ip} ({pattern})",
                description=(
                    f"{len(hits)} request(s) from {ip} targeted `{pattern}`"
                    + (f", and {len(succeeded)} returned HTTP 200 — the "
                       f"probe may have succeeded" if succeeded else
                       " (all returned errors, probe did not succeed)")
                    + "."
                ),
                ip=ip, count=len(hits),
                first_seen=min(e.timestamp for e in hits),
                last_seen=max(e.timestamp for e in hits),
                evidence=self._evidence(sorted(hits, key=lambda e: e.timestamp)),
                extra={"pattern": pattern, "http_200": len(succeeded)},
            ))
        return findings
