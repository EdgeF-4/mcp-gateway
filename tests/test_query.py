import os
import tempfile
import unittest

from tests.helpers import GatewayHarness, base_config, call_tool_payload

from mcp_gateway.auth import sha256_hex
from mcp_gateway.redaction import PLACEHOLDER


def _audit_config(db_path):
    config = base_config()
    config["auth"] = {
        "enabled": True,
        "api_keys": [
            {"client_id": "alice", "key_sha256": sha256_hex("alice-key"), "roles": ["user"]},
            {"client_id": "ops", "key_sha256": sha256_hex("ops-key"), "roles": ["user", "admin"]},
        ],
    }
    config["audit"] = {
        "enabled": True,
        "database_path": db_path,
        "redact": True,
        "admin_roles": ["admin"],
    }
    return config


class AuditQueryHttpTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "audit.db")

    def _exercise(self, harness):
        harness.post_mcp(
            call_tool_payload(
                "demo__echo", {"text": "hello", "token": "sk-live-abcdef1234567890abcd"}
            ),
            headers={"X-API-Key": "alice-key"},
        )
        harness.post_mcp(
            call_tool_payload("demo__boom", {}), headers={"X-API-Key": "alice-key"}
        )

    def test_admin_can_read_audit_and_args_are_redacted(self):
        with GatewayHarness(_audit_config(self.db_path)) as harness:
            self._exercise(harness)
            status, body = harness.get("/audit", headers={"X-API-Key": "ops-key"})
            self.assertEqual(status, 200)
            self.assertGreaterEqual(body["count"], 2)

            by_tool = {event["tool"]: event for event in body["events"]}
            echo = by_tool["echo"]
            self.assertEqual(echo["status"], "ok")
            self.assertEqual(echo["arguments"]["text"], "hello")
            self.assertEqual(echo["arguments"]["token"], PLACEHOLDER)
            self.assertEqual(by_tool["boom"]["status"], "error")

    def test_non_admin_is_forbidden(self):
        with GatewayHarness(_audit_config(self.db_path)) as harness:
            self._exercise(harness)
            status, body = harness.get("/audit", headers={"X-API-Key": "alice-key"})
            self.assertEqual(status, 403)
            self.assertIn("Next:", body["error"])

    def test_unauthenticated_is_rejected(self):
        with GatewayHarness(_audit_config(self.db_path)) as harness:
            status, body = harness.get("/audit")
            self.assertEqual(status, 401)
            self.assertIn("Next:", body["error"])

    def test_invalid_time_filter_is_actionable(self):
        with GatewayHarness(_audit_config(self.db_path)) as harness:
            status, body = harness.get(
                "/audit?since=not-a-time", headers={"X-API-Key": "ops-key"}
            )
            self.assertEqual(status, 400)
            self.assertIn("Next:", body["error"])

    def test_filter_by_status(self):
        with GatewayHarness(_audit_config(self.db_path)) as harness:
            self._exercise(harness)
            status, body = harness.get(
                "/audit?status=error", headers={"X-API-Key": "ops-key"}
            )
            self.assertEqual(status, 200)
            self.assertTrue(all(event["status"] == "error" for event in body["events"]))
            self.assertTrue(any(event["tool"] == "boom" for event in body["events"]))

    def test_filter_by_tool(self):
        with GatewayHarness(_audit_config(self.db_path)) as harness:
            self._exercise(harness)
            status, body = harness.get(
                "/audit?tool=echo", headers={"X-API-Key": "ops-key"}
            )
            self.assertTrue(all(event["tool"] == "echo" for event in body["events"]))

    def test_runtime_audit_read_failure_is_an_actionable_http_error(self):
        with GatewayHarness(_audit_config(self.db_path)) as harness:
            harness.gateway.audit.close()
            status, body = harness.get("/audit", headers={"X-API-Key": "ops-key"})

        self.assertEqual(status, 503)
        self.assertIn("audit store read failed", body["error"])
        self.assertIn("Next:", body["error"])

    def test_runtime_audit_write_failure_stays_inside_jsonrpc_boundary(self):
        with GatewayHarness(_audit_config(self.db_path)) as harness:
            harness.post_mcp(
                {"jsonrpc": "2.0", "id": 0, "method": "tools/list"},
                headers={"X-API-Key": "alice-key"},
            )
            harness.gateway.audit.close()
            status, body = harness.post_mcp(
                call_tool_payload("demo__echo", {"text": "may-run"}),
                headers={"X-API-Key": "alice-key"},
            )

        self.assertEqual(status, 200)
        self.assertEqual(body["error"]["code"], -32603)
        self.assertIn("audit store write failed", body["error"]["message"])
        self.assertIn("may already have run", body["error"]["message"])
        self.assertIn("Next:", body["error"]["message"])


if __name__ == "__main__":
    unittest.main()
