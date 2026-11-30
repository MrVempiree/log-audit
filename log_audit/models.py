"""Core data types for log-audit: parsed log events and findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class LogEvent:
    """One parsed line from a log file."""

    timestamp: datetime
    kind: str  # ssh_failed, ssh_accepted, sudo, sudo_failed, web
    ip: Optional[str] = None
    user: Optional[str] = None
    raw: str = ""
    source_file: str = ""
    # Extra structured fields, e.g. method/path/status/user_agent for web,
    # target user and command for sudo.
    extra: dict = field(default_factory=dict)


@dataclass
class Finding:
    """One detection result, with evidence quoted from the log."""

    rule: str
    severity: str  # low | medium | high | critical
    title: str
    description: str
    ip: Optional[str] = None
    user: Optional[str] = None
    count: int = 1
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    evidence: list = field(default_factory=list)  # raw log lines
    extra: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"invalid severity: {self.severity!r}")

    def to_dict(self) -> dict:
        """Serialisable form used by the JSON and Markdown reports."""

        def _ts(value: Optional[datetime]) -> Optional[str]:
            return value.isoformat(sep=" ") if value else None

        return {
            "rule": self.rule,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "ip": self.ip,
            "user": self.user,
            "count": self.count,
            "first_seen": _ts(self.first_seen),
            "last_seen": _ts(self.last_seen),
            "evidence": list(self.evidence),
            "extra": dict(self.extra),
        }
