import subprocess
import sys
import unittest


class DemoTest(unittest.TestCase):
    def test_demo_proves_the_documented_custom_transport_flow(self):
        result = subprocess.run(
            [sys.executable, "-m", "mcp_gateway", "--demo"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASS authentication and policy-filtered catalog", result.stdout)
        self.assertIn("PASS redacted audit trail", result.stdout)
        self.assertIn("SCOPE custom synchronous HTTP transport", result.stdout)
        self.assertIn("NOT VERIFIED current standard client interoperability", result.stdout)

    def test_demo_errors_prints_three_next_actions(self):
        result = subprocess.run(
            [sys.executable, "-m", "mcp_gateway", "--demo-errors"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("FAILURE missing credential", result.stdout)
        self.assertIn("FAILURE invalid JSON", result.stdout)
        self.assertIn("FAILURE policy denial", result.stdout)
        self.assertEqual(result.stdout.count("FAILURE "), 3)
        self.assertGreaterEqual(result.stdout.count("Next:"), 3)


if __name__ == "__main__":
    unittest.main()
