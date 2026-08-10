import json
import queue
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path


class CliLifecycleTest(unittest.TestCase):
    def test_sigterm_stops_server_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "server": {"host": "127.0.0.1", "port": 0},
                        "upstreams": [],
                    }
                ),
                encoding="utf-8",
            )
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


if __name__ == "__main__":
    unittest.main()
