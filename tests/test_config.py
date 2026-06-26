import json
import os
import tempfile
import unittest

from tests.helpers import REPO_ROOT, base_config

from mcp_gateway import config as config_module
from mcp_gateway.config import from_dict, load_config
from mcp_gateway.errors import ConfigError


class ConfigTest(unittest.TestCase):
    def test_defaults_applied(self):
        cfg = from_dict({"upstreams": []})
        self.assertEqual(cfg.server.host, "127.0.0.1")
        self.assertEqual(cfg.server.port, 8080)
        self.assertEqual(cfg.routing.namespace_separator, "__")
        self.assertEqual(cfg.upstreams, ())

    def test_parses_upstream(self):
        cfg = from_dict(base_config())
        self.assertEqual(len(cfg.upstreams), 1)
        upstream = cfg.upstreams[0]
        self.assertEqual(upstream.name, "demo")
        self.assertEqual(upstream.transport, "stdio")
        self.assertTrue(upstream.enabled)

    def test_enabled_upstreams_filters_disabled(self):
        raw = base_config()
        raw["upstreams"].append(
            {"name": "off", "transport": "stdio", "command": "true", "enabled": False}
        )
        cfg = from_dict(raw)
        self.assertEqual(len(cfg.upstreams), 2)
        self.assertEqual(len(cfg.enabled_upstreams), 1)

    def test_rejects_bad_port(self):
        with self.assertRaises(ConfigError):
            from_dict({"server": {"port": 70000}, "upstreams": []})

    def test_rejects_unsupported_transport(self):
        with self.assertRaises(ConfigError):
            from_dict({"upstreams": [{"name": "x", "transport": "ssh", "command": "x"}]})

    def test_rejects_missing_command(self):
        with self.assertRaises(ConfigError):
            from_dict({"upstreams": [{"name": "x", "transport": "stdio"}]})

    def test_rejects_duplicate_upstream_name(self):
        raw = {
            "upstreams": [
                {"name": "dup", "transport": "stdio", "command": "a"},
                {"name": "dup", "transport": "stdio", "command": "b"},
            ]
        }
        with self.assertRaises(ConfigError):
            from_dict(raw)

    def test_unknown_sections_are_ignored(self):
        cfg = from_dict({"upstreams": [], "future_section": {"anything": 1}})
        self.assertIn("future_section", cfg.raw)

    def test_load_config_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "config.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(base_config(), fh)
            cfg = load_config(path)
            self.assertEqual(len(cfg.upstreams), 1)

    def test_load_missing_file_raises(self):
        with self.assertRaises(ConfigError):
            load_config("/nonexistent/path/config.json")

    def test_shipped_example_config_is_valid(self):
        path = os.path.join(REPO_ROOT, "config.example.json")
        cfg = load_config(path)
        self.assertGreaterEqual(len(cfg.upstreams), 1)
        self.assertEqual(config_module.from_dict(cfg.raw).server.port, cfg.server.port)


if __name__ == "__main__":
    unittest.main()
