"""Operator helpers must pair each failure with a concrete next action."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=ROOT,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )


class OperatorErrorTest(unittest.TestCase):
    def test_gateway_invalid_argument_is_actionable(self) -> None:
        result = run(sys.executable, "-m", "mcp_gateway", "--not-a-real-option")

        self.assertEqual(result.returncode, 2)
        self.assertIn("Next:", result.stdout)
        self.assertIn("--help", result.stdout)

    def test_hash_key_missing_argument_is_actionable(self) -> None:
        result = run(sys.executable, "scripts/hash_key.py")

        self.assertEqual(result.returncode, 2)
        self.assertIn("Next:", result.stdout)
        self.assertIn("--generate", result.stdout)

    def test_hash_key_invalid_argument_is_actionable(self) -> None:
        result = run(sys.executable, "scripts/hash_key.py", "--not-a-real-option")

        self.assertEqual(result.returncode, 2)
        self.assertIn("Next:", result.stdout)
        self.assertIn("--help", result.stdout)

    def test_publish_missing_tools_is_actionable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            environment = {"HOME": directory, "PATH": directory}
            result = run("/bin/bash", "scripts/publish.sh", env=environment)

        self.assertEqual(result.returncode, 1)
        self.assertIn("curl is required", result.stdout)
        self.assertIn("Next:", result.stdout)
        self.assertIn("rerun scripts/publish.sh", result.stdout)

    def test_publish_missing_token_is_actionable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            environment = {"HOME": directory, "PATH": "/usr/bin:/bin"}
            result = run("/bin/bash", "scripts/publish.sh", env=environment)

        self.assertEqual(result.returncode, 1)
        self.assertIn("token file not found", result.stdout)
        self.assertIn("Next:", result.stdout)
        self.assertIn("mode 600", result.stdout)

    def test_control_plane_initialisation_failure_is_actionable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "server": {
                            "host": "127.0.0.1",
                            "port": 0,
                            "request_timeout_seconds": 1,
                            "max_body_bytes": 1024,
                            "allowed_origins": [],
                        },
                        "routing": {"namespace_separator": "__"},
                        "upstreams": [],
                        "audit": {
                            "enabled": True,
                            "database_path": "/proc/mcp-gateway-audit/audit.db",
                            "redact": True,
                            "admin_roles": [],
                        },
                    }
                ),
                encoding="utf-8",
            )

            result = run(sys.executable, "-m", "mcp_gateway", "--config", str(config_path))

        self.assertEqual(result.returncode, 1)
        self.assertNotIn("Traceback", result.stdout)
        self.assertIn("could not initialise the configured control plane", result.stdout)
        self.assertIn("Next:", result.stdout)
        self.assertIn("audit database directory", result.stdout)
