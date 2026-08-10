import json
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path


class CliLifecycleTest(unittest.TestCase):
    def _write_config(self, directory, port):
        config_path = Path(directory) / "config.json"
        config_path.write_text(
            json.dumps(
                {
                    "server": {"host": "127.0.0.1", "port": port},
                    "upstreams": [],
                }
            ),
            encoding="utf-8",
        )
        return config_path

    def test_sigterm_stops_server_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = self._write_config(tmp, 0)
            proc = subprocess.Popen(
                [sys.executable, "-m", "mcp_gateway", "--config", str(config_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            first_stderr_line = queue.Queue()
            reader = threading.Thread(
                target=lambda: first_stderr_line.put(proc.stderr.readline()), daemon=True
            )
            reader.start()
            try:
                startup = first_stderr_line.get(timeout=5)
                self.assertIn("listening on", startup)
                proc.terminate()
                self.assertEqual(proc.wait(timeout=5), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()
                reader.join(timeout=1)

    def test_bind_failure_is_actionable_without_a_traceback(self):
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen()
            port = occupied.getsockname()[1]
            with tempfile.TemporaryDirectory() as tmp:
                config_path = self._write_config(tmp, port)
                result = subprocess.run(
                    [sys.executable, "-m", "mcp_gateway", "--config", str(config_path)],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
        self.assertEqual(result.returncode, 1)
        self.assertIn("server error: could not listen on", result.stderr)
        self.assertIn("Next:", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_missing_config_error_names_the_recovery_command(self):
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "mcp_gateway",
                "--config",
                "config-that-does-not-exist.json",
                "--check-config",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("configuration file not found", result.stderr)
        self.assertIn("Next:", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_missing_upstream_command_is_actionable_without_a_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "server": {"host": "127.0.0.1", "port": 0},
                        "upstreams": [
                            {
                                "name": "missing",
                                "transport": "stdio",
                                "command": "mcp-gateway-command-that-does-not-exist",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            result = subprocess.run(
                [sys.executable, "-m", "mcp_gateway", "--config", str(config_path)],
                capture_output=True,
                text=True,
                timeout=5,
            )
        self.assertEqual(result.returncode, 1)
        self.assertIn("startup error:", result.stderr)
        self.assertIn("Next:", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
