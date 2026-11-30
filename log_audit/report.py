"""Report rendering for log-audit: terminal, JSON and Markdown."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime
from typing import Dict, List

from .models import Finding, LogEvent

_SEVERITY_EMOJI = {
    "critical": "🔴 CRITICAL",
    "high": "🟠 HIGH",
    "medium": "🟡 MEDIUM",
    "low": "🔵 LOW",
}


def build_summary(findings: List[Finding], events: List[LogEvent],
                  total_lines: int) -> Dict:
    """Aggregate stats shared by every report format."""
    by_severity = Counter(f.severity for f in findings)
    by_rule = Counter(f.rule for f in findings)
    timestamps = [e.timestamp for e in events]
    return {
        "total_lines": total_lines,
        "parsed_events": len(events),
        "unparsed_lines": total_lines - len(events),
        "findings": len(findings),
        "by_severity": {sev: by_severity.get(sev, 0)
                        for sev in ("critical", "high", "medium", "low")},
        "by_rule": dict(by_rule),
        "unique_ips": len({e.ip for e in events if e.ip}),
        "time_range": {
            "first": min(timestamps).isoformat(sep=" ") if timestamps else None,
            "last": max(timestamps).isoformat(sep=" ") if timestamps else None,
        },
    }


def render_terminal(findings: List[Finding], summary: Dict) -> str:
    """Human-readable terminal report."""
    lines = ["", "log-audit — security audit report", "=" * 34, ""]
    lines.append(
        f"Parsed {summary['parsed_events']} events from "
        f"{summary['total_lines']} lines "
        f"({summary['unparsed_lines']} unrecognised). "
        f"{summary['findings']} finding(s): "
        + ", ".join(f"{sev}={summary['by_severity'][sev]}"
                    for sev in ("critical", "high", "medium", "low"))
        + "."
    )
    lines.append("")
    if not findings:
        lines.append("No suspicious activity detected. ✅")
        return "\n".join(lines)

    for finding in findings:
        lines.append(f"[{_SEVERITY_EMOJI[finding.severity]}] {finding.title}")
        lines.append(f"  rule: {finding.rule}  |  count: {finding.count}")
        if finding.first_seen:
            lines.append(
                f"  first: {finding.first_seen}  last: {finding.last_seen}")
        lines.append(f"  {finding.description}")
        for raw in finding.evidence:
            lines.append(f"    > {raw}")
        lines.append("")
    return "\n".join(lines)


def render_json(findings: List[Finding], summary: Dict) -> str:
    """Machine-readable JSON report."""
    payload = {
        "tool": "log-audit",
        "generated_at": datetime.now().isoformat(sep=" ", timespec="seconds"),
        "summary": summary,
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)


def render_markdown(findings: List[Finding], summary: Dict) -> str:
    """Markdown report, suitable for attaching to a ticket or a README."""
    out = ["# log-audit report", ""]
    out.append("| Metric | Value |")
    out.append("| --- | --- |")
    out.append(f"| Lines scanned | {summary['total_lines']} |")
    out.append(f"| Events parsed | {summary['parsed_events']} |")
    out.append(f"| Findings | {summary['findings']} |")
    for sev in ("critical", "high", "medium", "low"):
        out.append(f"| {sev.title()} findings | {summary['by_severity'][sev]} |")
    out.append(f"| Unique source IPs | {summary['unique_ips']} |")
    out.append("")
    if not findings:
        out.append("No suspicious activity detected.")
        return "\n".join(out)
    out.append("## Findings")
    out.append("")
    for finding in findings:
        out.append(f"### [{finding.severity.upper()}] {finding.title}")
        out.append("")
        out.append(f"- **Rule:** `{finding.rule}`")
        out.append(f"- **Count:** {finding.count}")
        if finding.first_seen:
            out.append(f"- **First seen:** {finding.first_seen}")
            out.append(f"- **Last seen:** {finding.last_seen}")
        out.append("")
        out.append(finding.description)
        out.append("")
        out.append("**Evidence:**")
        out.append("")
        for raw in finding.evidence:
            out.append(f"```\n{raw}\n```")
        out.append("")
    return "\n".join(out)
