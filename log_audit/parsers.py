"""Log parsers for log-audit.

Supported formats
-----------------
* SSH auth logs — ``/var/log/auth.log`` (Debian/Ubuntu) and
  ``/var/log/secure`` (RHEL/CentOS): ``sshd`` accepted/failed password and
  publickey lines, plus ``sudo`` session lines and sudo auth failures.
* Web access logs — Apache/Nginx combined log format (and the shorter
  common log format without referrer/user-agent).

Syslog lines carry no year, so the parser assumes the current year unless
``default_year`` is given. All timestamps are normalised to naive UTC.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Optional

from .models import LogEvent

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

_SSHD_FAILED = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) "
    r"(?P<time>\d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: "
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+)"
    r" from (?P<ip>\S+) port \d+ ssh2"
)
_SSHD_ACCEPTED = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) "
    r"(?P<time>\d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: "
    r"Accepted (?:password|publickey) for (?P<user>\S+)"
    r" from (?P<ip>\S+) port \d+ ssh2"
)
_SUDO = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) "
    r"(?P<time>\d{2}:\d{2}:\d{2}) \S+ sudo:\s+"
    r"(?P<user>\S+) : .*?USER=(?P<target>\S+) ; COMMAND=(?P<command>.*)$"
)
_SUDO_AUTH_FAILURE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) "
    r"(?P<time>\d{2}:\d{2}:\d{2}) \S+ sudo: "
    r"pam_unix\(sudo:auth\): authentication failure; .*?user=(?P<user>\S+)"
)

_WEB = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+) (?P<proto>[^"]*)" '
    r"(?P<status>\d{3}) (?P<size>\S+)"
    r'(?: "(?P<referrer>[^"]*)" "(?P<ua>[^"]*)")?'
)


def parse_syslog_timestamp(mon: str, day: str, time_str: str,
                          year: Optional[int] = None) -> Optional[datetime]:
    """Build a datetime from a syslog ``Mon DD HH:MM:SS`` stamp.

    Returns ``None`` for an unknown month abbreviation.
    """
    month = _MONTHS.get(mon)
    if month is None:
        return None
    year = year if year is not None else datetime.now().year
    try:
        hour, minute, second = (int(part) for part in time_str.split(":"))
        return datetime(year, month, int(day), hour, minute, second)
    except ValueError:
        # Impossible calendar values (e.g. "Nov 32", "Feb 99", "25:99:99")
        # come from corrupt or hostile log lines: skip the line instead of
        # killing the whole run.
        return None


def parse_web_timestamp(raw: str) -> Optional[datetime]:
    """Parse an access-log timestamp like ``30/Nov/2026:10:30:00 +0000``."""
    try:
        parsed = datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    # Normalise to naive UTC so all events compare the same way.
    return parsed.astimezone(timezone.utc).replace(tzinfo=None)


def parse_auth_line(line: str, year: Optional[int] = None) -> Optional[LogEvent]:
    """Parse one ``sshd`` / ``sudo`` line from an auth log.

    Returns ``None`` when the line is not a recognised auth event
    (other sshd chatter, cron, kernel messages, ...).
    """
    match = _SSHD_FAILED.match(line)
    if match:
        ts = parse_syslog_timestamp(match.group("mon"), match.group("day"),
                                    match.group("time"), year)
        if ts is None:
            return None
        return LogEvent(timestamp=ts, kind="ssh_failed",
                        ip=match.group("ip"), user=match.group("user"),
                        raw=line)

    match = _SSHD_ACCEPTED.match(line)
    if match:
        ts = parse_syslog_timestamp(match.group("mon"), match.group("day"),
                                    match.group("time"), year)
        if ts is None:
            return None
        return LogEvent(timestamp=ts, kind="ssh_accepted",
                        ip=match.group("ip"), user=match.group("user"),
                        raw=line)

    match = _SUDO.match(line)
    if match:
        ts = parse_syslog_timestamp(match.group("mon"), match.group("day"),
                                    match.group("time"), year)
        if ts is None:
            return None
        return LogEvent(
            timestamp=ts, kind="sudo", user=match.group("user"), raw=line,
            extra={"target_user": match.group("target"),
                   "command": match.group("command")},
        )

    match = _SUDO_AUTH_FAILURE.match(line)
    if match:
        ts = parse_syslog_timestamp(match.group("mon"), match.group("day"),
                                    match.group("time"), year)
        if ts is None:
            return None
        return LogEvent(timestamp=ts, kind="sudo_failed",
                        user=match.group("user"), raw=line)

    return None


def parse_web_line(line: str) -> Optional[LogEvent]:
    """Parse one Apache/Nginx combined (or common) access-log line."""
    match = _WEB.match(line)
    if not match:
        return None
    ts = parse_web_timestamp(match.group("ts"))
    if ts is None:
        return None
    try:
        size = None if match.group("size") == "-" else int(match.group("size"))
    except ValueError:
        # Non-numeric size (e.g. a corrupt or hostile log line): the line
        # does not match the access-log format, so skip it.
        return None
    user = match.group("user")
    return LogEvent(
        timestamp=ts, kind="web", ip=match.group("ip"),
        user=None if user == "-" else user, raw=line,
        extra={
            "method": match.group("method"),
            "path": match.group("path"),
            "status": int(match.group("status")),
            "size": size,
            "referrer": match.group("referrer") or "",
            "user_agent": match.group("ua") or "",
        },
    )


def parse_line(line: str, year: Optional[int] = None) -> Optional[LogEvent]:
    """Try the web format first, then the auth format."""
    event = parse_web_line(line)
    if event is not None:
        return event
    return parse_auth_line(line, year=year)


def parse_lines(lines: Iterable[str], year: Optional[int] = None,
                source_file: str = "") -> List[LogEvent]:
    """Parse an iterable of lines, silently skipping unrecognised ones."""
    events: List[LogEvent] = []
    for line in lines:
        line = line.rstrip("\n")
        if not line.strip():
            continue
        event = parse_line(line, year=year)
        if event is not None:
            event.source_file = source_file
            events.append(event)
    return events


def parse_file(path: str, year: Optional[int] = None) -> List[LogEvent]:
    """Parse a whole log file (auth or web, auto-detected per line)."""
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return parse_lines(text.splitlines(), year=year, source_file=path)


def count_lines(path: str) -> int:
    """Total lines in a file (parsed or not) — used for the report stats."""
    with open(path, encoding="utf-8", errors="replace") as handle:
        return sum(1 for _ in handle)
