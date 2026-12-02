"""Command-line interface for log-audit.

Examples
--------
    python3 -m log_audit /var/log/auth.log
    python3 -m log_audit auth.log access.log --format json --output report.json
    python3 -m log_audit auth.log --since 24h --config config.json
    python3 -m log_audit auth.log --format markdown --fail-on medium
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Optional

from . import __version__
from .config import load_config
from .detectors import (
    SCANNER_USER_AGENTS,
    SUSPICIOUS_PATH_PATTERNS,
    Detector,
)
from .models import SEVERITY_RANK
from .parsers import count_lines, parse_file
from .report import (
    build_summary,
    render_json,
    render_markdown,
    render_terminal,
)

_RELATIVE_SINCE = re.compile(r"^(\d+)([smhd])$")


def parse_since(value: str, now: Optional[datetime] = None) -> datetime:
    """Parse ``--since``: ``30m`` / ``24h`` / ``7d`` relative, or ISO datetime.

    Relative values are measured back from ``now`` (defaults to the
    current time); ISO values are taken as absolute.
    """
    now = now or datetime.now()
    match = _RELATIVE_SINCE.match(value.strip())
    if match:
        amount, unit = int(match.group(1)), match.group(2)
        delta = {"s": timedelta(seconds=amount),
                 "m": timedelta(minutes=amount),
                 "h": timedelta(hours=amount),
                 "d": timedelta(days=amount)}[unit]
        return now - delta
    try:
        return datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(
            f"invalid --since value {value!r}: use 30m, 24h, 7d or an "
            f"ISO datetime like 2026-11-30T00:00:00") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-audit",
        description="Audit SSH auth, sudo and web access logs for "
                    "suspicious activity.",
    )
    parser.add_argument("logfiles", nargs="+",
                        help="log file(s) to audit (auth.log, secure, "
                             "access.log, ...)")
    parser.add_argument("--config", default=None,
                        help="JSON config file (thresholds, hours, "
                             "allowlisted/known IPs)")
    parser.add_argument("--format", choices=("terminal", "json", "markdown"),
                        default="terminal", help="report format")
    parser.add_argument("--output", default=None,
                        help="write the report to this file instead of stdout")
    parser.add_argument("--since", default=None,
                        help="only analyse events after this time "
                             "(e.g. 24h, 7d, 2026-11-30T00:00:00)")
    parser.add_argument("--year", type=int, default=None,
                        help="year to assume for syslog lines (default: "
                             "current year)")
    parser.add_argument("--state-file", default=None,
                        help="JSON file tracking first-seen IPs across runs; "
                             "IPs already in it are not flagged as new. "
                             "IPs that trigger a finding are never recorded "
                             "as known, so an attacker IP keeps being "
                             "flagged until it is allowlisted.")
    parser.add_argument("--fail-on", choices=("low", "medium", "high",
                                              "critical", "never"),
                        default="high",
                        help="exit non-zero when a finding of at least this "
                             "severity exists (default: high)")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    return parser


def _load_state(path: Optional[str]) -> dict:
    if path is None:
        return {}
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in state file {path}: {exc}") from exc


def _save_state(path: Optional[str], known_ips: set) -> None:
    if path is None:
        return
    existing = _load_state(path)
    for ip in known_ips:
        existing.setdefault(ip, datetime.now().isoformat(sep=" ",
                                                         timespec="seconds"))
    Path(path).write_text(json.dumps(existing, indent=2, sort_keys=True),
                          encoding="utf-8")


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        config = load_config(args.config)
    except (FileNotFoundError, ValueError) as exc:
        print(f"log-audit: error: {exc}", file=sys.stderr)
        return 2

    # Extra patterns from config extend the built-in lists.
    extra_paths = tuple(config.get("extra_suspicious_paths") or [])
    extra_agents = tuple(config.get("extra_scanner_user_agents") or [])
    if extra_paths or extra_agents:
        import log_audit.detectors as detectors_mod
        detectors_mod.SUSPICIOUS_PATH_PATTERNS = (
            SUSPICIOUS_PATH_PATTERNS + tuple(extra_paths))
        detectors_mod.SCANNER_USER_AGENTS = (
            SCANNER_USER_AGENTS + tuple(extra_agents))

    try:
        since = parse_since(args.since) if args.since else None
    except ValueError as exc:
        print(f"log-audit: error: {exc}", file=sys.stderr)
        return 2

    events, total_lines = [], 0
    for logfile in args.logfiles:
        if not Path(logfile).is_file():
            print(f"log-audit: error: no such file: {logfile}", file=sys.stderr)
            return 2
        total_lines += count_lines(logfile)
        events.extend(parse_file(logfile, year=args.year))

    if since is not None:
        events = [e for e in events if e.timestamp >= since]

    try:
        state = _load_state(args.state_file)
    except ValueError as exc:
        print(f"log-audit: error: {exc}", file=sys.stderr)
        return 2
    known_ips = set(state.keys())

    detector = Detector(config, known_ips=known_ips)
    findings = detector.run(events)
    summary = build_summary(findings, events, total_lines)

    if args.format == "json":
        output = render_json(findings, summary)
    elif args.format == "markdown":
        output = render_markdown(findings, summary)
    else:
        output = render_terminal(findings, summary)

    if args.output:
        Path(args.output).write_text(output + "\n", encoding="utf-8")
    else:
        print(output)

    # Persist first-seen IPs so the next run only flags genuinely new ones.
    # IPs that triggered a finding are NOT recorded as known: an attacker
    # IP seen once must not be laundered into a "known" host by appearing
    # in the state file -- it keeps being flagged new_ip on every run
    # until an admin allowlists it or adds it to known_ips in the config.
    # (The new_ip finding itself does not block recording: it is the
    # first-sighting alert, not evidence of malice. And IPs already in
    # the state file stay there -- they are genuinely known, just also
    # suspicious in this run -- their other findings still fire.)
    if args.state_file:
        flagged_ips = {f.ip for f in findings
                       if f.ip and f.rule != "new_ip"}
        _save_state(args.state_file,
                    ({e.ip for e in events if e.ip} | known_ips) - flagged_ips)

    if args.fail_on != "never":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in findings):
            return 1
    return 0
