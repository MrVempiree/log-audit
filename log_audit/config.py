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


def _require_int(config: Dict[str, Any], key: str, minimum: int,
                 maximum: int | None = None) -> None:
    """Validate one numeric setting: a real int in range, never a bool,
    string or float (those used to reach ``int(...)`` in the detectors and
    crash, or silently change meaning, at scan time)."""
    value = config.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"config {key!r} must be an integer, got {value!r}")
    if value < minimum or (maximum is not None and value > maximum):
        bound = f"{minimum}..{maximum}" if maximum is not None else f">= {minimum}"
        raise ValueError(
            f"config {key!r} must be in {bound}, got {value}")


def _require_str_list(config: Dict[str, Any], key: str) -> None:
    value = config.get(key)
    if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value):
        raise ValueError(
            f"config {key!r} must be a list of strings, got {value!r}")


def validate_config(config: Dict[str, Any]) -> Dict[str, Any]:
    """Validate a merged config dict; raises ``ValueError`` on bad values."""
    _require_int(config, "brute_force_threshold", 1)
    _require_int(config, "brute_force_window_minutes", 1)
    _require_int(config, "success_after_failures_minutes", 1)
    _require_int(config, "credential_stuffing_user_threshold", 1)
    _require_int(config, "work_hours_start", 0, 23)
    _require_int(config, "work_hours_end", 1, 24)
    if config["work_hours_start"] >= config["work_hours_end"]:
        raise ValueError(
            "config 'work_hours_start' must be before 'work_hours_end', got "
            f"{config['work_hours_start']}..{config['work_hours_end']}")
    for key in ("allowlisted_ips", "known_ips", "extra_suspicious_paths",
                "extra_scanner_user_agents"):
        _require_str_list(config, key)
    return config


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
        return validate_config(config)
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
    return validate_config(config)
