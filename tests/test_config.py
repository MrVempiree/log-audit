"""Tests for config loading and --since parsing."""

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from log_audit.cli import parse_since
from log_audit.config import DEFAULT_CONFIG, load_config


class TestLoadConfig(unittest.TestCase):
    def test_none_returns_defaults(self):
        config = load_config(None)
        self.assertEqual(config["brute_force_threshold"], 5)
        self.assertEqual(config["work_hours_start"], 6)
        self.assertEqual(config["work_hours_end"], 22)
        self.assertEqual(config["allowlisted_ips"], [])

    def test_user_values_override_defaults(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                        delete=False) as handle:
            json.dump({"brute_force_threshold": 3,
                       "allowlisted_ips": ["192.0.2.10"]}, handle)
            path = handle.name
        try:
            config = load_config(path)
            self.assertEqual(config["brute_force_threshold"], 3)
            self.assertEqual(config["allowlisted_ips"], ["192.0.2.10"])
            # Untouched defaults survive.
            self.assertEqual(config["work_hours_start"], 6)
        finally:
            os.unlink(path)

    def test_invalid_json_raises_value_error(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                        delete=False) as handle:
            handle.write("{not valid json")
            path = handle.name
        try:
            with self.assertRaises(ValueError):
                load_config(path)
        finally:
            os.unlink(path)

    def test_non_object_json_raises_value_error(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                        delete=False) as handle:
            handle.write("[1, 2, 3]")
            path = handle.name
        try:
            with self.assertRaises(ValueError):
                load_config(path)
        finally:
            os.unlink(path)

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            load_config("/tmp/does-not-exist-log-audit-config.json")

    def test_defaults_are_not_mutated(self):
        config = load_config(None)
        config["allowlisted_ips"].append("1.2.3.4")
        self.assertEqual(DEFAULT_CONFIG["allowlisted_ips"], [])

    def test_example_config_loads(self):
        path = os.path.join(os.path.dirname(__file__), "..", "examples",
                            "config.json")
        config = load_config(path)
        self.assertEqual(config["brute_force_threshold"], 5)
        self.assertIn("192.0.2.10", config["allowlisted_ips"])


class TestParseSince(unittest.TestCase):
    NOW = datetime(2026, 11, 30, 12, 0, 0)

    def test_relative_hours(self):
        self.assertEqual(parse_since("24h", now=self.NOW),
                         datetime(2026, 11, 29, 12, 0, 0))

    def test_relative_minutes(self):
        self.assertEqual(parse_since("30m", now=self.NOW),
                         datetime(2026, 11, 30, 11, 30, 0))

    def test_relative_days(self):
        self.assertEqual(parse_since("7d", now=self.NOW),
                         datetime(2026, 11, 23, 12, 0, 0))

    def test_iso_datetime(self):
        self.assertEqual(parse_since("2026-11-30T00:00:00"),
                         datetime(2026, 11, 30, 0, 0, 0))

    def test_invalid_value_raises(self):
        with self.assertRaises(ValueError):
            parse_since("yesterday")


    def test_string_threshold_is_rejected(self):
        # A string like "5" used to reach int(...) in the detectors and
        # crash (or silently change meaning) at scan time.
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                        delete=False) as handle:
            json.dump({"brute_force_threshold": "5"}, handle)
            path = handle.name
        try:
            with self.assertRaises(ValueError):
                load_config(path)
        finally:
            os.unlink(path)

    def test_float_and_bool_numerics_are_rejected(self):
        for bad in ({"brute_force_threshold": 5.0},
                    {"brute_force_threshold": True},
                    {"work_hours_start": 25},
                    {"work_hours_end": 0},
                    {"work_hours_start": 22, "work_hours_end": 6},
                    {"brute_force_threshold": 0},
                    {"allowlisted_ips": "192.0.2.10"},
                    {"known_ips": [123]}):
            with tempfile.NamedTemporaryFile("w", suffix=".json",
                                            delete=False) as handle:
                json.dump(bad, handle)
                path = handle.name
            try:
                with self.assertRaises(ValueError, msg=str(bad)):
                    load_config(path)
            finally:
                os.unlink(path)


if __name__ == "__main__":
    unittest.main()
