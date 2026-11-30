"""Configuration for log-audit (JSON file, all settings optional)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

DEFAULT_CONFIG: Dict[str, Any] = {
    # Brute force: this many failed SSH logins from one IP inside the window.
    "brute_force_threshold": 5,
    "brute_force_window_minutes": 10,
    # How far back to look for failures before a successful login.
    "success_after_failures_minutes": 60,
    # Credential stuffing: distinct usernames tried by one IP.
    "credential_stuffing_user_threshold": 5,
    # Working hours (24h clock). Logins outside count as off-hours.
    "work_hours_start": 6,
    "work_hours_end": 22,
    # IPs that never raise findings (office NAT, monitoring hosts, ...).
    "allowlisted_ips": [],
    # IPs already known — first-seen findings are skipped for these.
    "known_ips": [],
    # Extra suspicious path fragments / scanner user-agents to flag.
    "extra_suspicious_paths": [],
    "extra_scanner_user_agents": [],
}


def load_config(path: str | None) -> Dict[str, Any]:
    """Load a JSON config file over the defaults.

    ``None`` returns a copy of the defaults. Raises ``ValueError`` on
    invalid JSON and ``FileNotFoundError`` for a missing file.
    """
    config = dict(DEFAULT_CONFIG)
    # Copy mutable defaults so callers cannot mutate the module constant.
    config["allowlisted_ips"] = list(DEFAULT_CONFIG["allowlisted_ips"])
    config["known_ips"] = list(DEFAULT_CONFIG["known_ips"])
    config["extra_suspicious_paths"] = []
    config["extra_scanner_user_agents"] = []
    if path is None:
        return config
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        raise
    try:
        user_config = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in config {path}: {exc}") from exc
    if not isinstance(user_config, dict):
        raise ValueError(f"config {path} must contain a JSON object")
    config.update(user_config)
    return config
