import json
import socket
import unittest

from tests.helpers import GatewayHarness, base_config, call_tool_payload, http_request

from mcp_gateway.redaction import PLACEHOLDER
from mcp_gateway.version import PROTOCOL_VERSION


class PassthroughTest(unittest.TestCase):
    def test_healthz(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.get("/healthz")
            self.assertEqual(status, 200)
            self.assertEqual(body, {"status": "ok"})

    def test_unknown_endpoint_is_actionable(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.get("/does-not-exist")
            self.assertEqual(status, 404)
            self.assertIn("Next:", body["error"])

    def test_disabled_audit_endpoint_is_actionable(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.get("/audit")
            self.assertEqual(status, 404)
            self.assertIn("Next:", body["error"])

    def test_initialize(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.post_mcp(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
            )
            self.assertEqual(status, 200)
            self.assertEqual(body["result"]["serverInfo"]["name"], "mcp-gateway")
            self.assertIn("tools", body["result"]["capabilities"])

    def test_initialize_reports_supported_version(self):
        with GatewayHarness(base_config()) as harness:
            _, body = harness.post_mcp(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2099-01-01"},
                }
            )
            self.assertEqual(body["result"]["protocolVersion"], PROTOCOL_VERSION)

    def test_tools_list_is_namespaced(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.post_mcp(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
            )
            self.assertEqual(status, 200)
            names = {t["name"] for t in body["result"]["tools"]}
            self.assertEqual(
                names, {"demo__echo", "demo__add", "demo__reveal_token", "demo__boom"}
            )

    def test_call_tool_echo_passthrough(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.post_mcp(
                call_tool_payload("demo__echo", {"text": "round trip"})
            )
            self.assertEqual(status, 200)
            self.assertEqual(body["result"]["content"][0]["text"], "round trip")

    def test_call_tool_add_passthrough(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.post_mcp(call_tool_payload("demo__add", {"a": 40, "b": 2}))
            self.assertEqual(body["result"]["content"][0]["text"], "42")

    def test_unknown_tool_returns_method_not_found(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.post_mcp(call_tool_payload("demo__missing", {}))
            self.assertEqual(status, 200)
            self.assertEqual(body["error"]["code"], -32601)

    def test_upstream_error_is_surfaced(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.post_mcp(call_tool_payload("demo__boom", {}))
            self.assertEqual(status, 200)
            self.assertEqual(body["error"]["code"], -32010)

    def test_notification_gets_no_body(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.post_mcp(
                {"jsonrpc": "2.0", "method": "notifications/initialized"}
            )
            self.assertEqual(status, 204)
            self.assertIsNone(body)

    def test_recognized_notification_gets_no_body(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.post_mcp(
                {"jsonrpc": "2.0", "method": "initialize", "params": {}}
            )
            self.assertEqual(status, 204)
            self.assertIsNone(body)

    def test_tool_call_notification_is_processed_without_a_body(self):
        with GatewayHarness(base_config()) as harness:
            called = []
            harness.gateway.upstreams["demo"].call_tool = lambda name, arguments: (
                called.append((name, arguments)) or {"content": []}
            )
            payload = call_tool_payload("demo__echo", {"text": "run"})
            payload.pop("id")
            status, body = harness.post_mcp(payload)
            self.assertEqual(status, 204)
            self.assertIsNone(body)
            self.assertEqual(called, [("echo", {"text": "run"})])

    def test_empty_batch_is_invalid(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.post_mcp([])
            self.assertEqual(status, 200)
            self.assertEqual(body["error"]["code"], -32600)

    def test_non_object_params_are_invalid(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.post_mcp(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": []}
            )
            self.assertEqual(status, 200)
            self.assertEqual(body["error"]["code"], -32602)

    def test_non_object_tool_arguments_are_invalid(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.post_mcp(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "demo__echo", "arguments": []},
                }
            )
            self.assertEqual(status, 200)
            self.assertEqual(body["error"]["code"], -32602)
            self.assertIn("Next:", body["error"]["message"])

    def test_untrusted_browser_origin_is_rejected(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.post_mcp(
                call_tool_payload("demo__add", {"a": 20, "b": 22}),
                headers={"Origin": "https://untrusted.example"},
            )
            self.assertEqual(status, 403)
            self.assertIn("origin not allowed", body["error"])
            self.assertIn("Next:", body["error"])

    def test_explicitly_allowed_browser_origin_is_accepted(self):
        config = base_config()
        config["server"] = dict(
            config["server"], allowed_origins=["https://console.example"]
        )
        with GatewayHarness(config) as harness:
            status, body = harness.post_mcp(
                call_tool_payload("demo__add", {"a": 20, "b": 22}),
                headers={"Origin": "https://console.example"},
            )
            self.assertEqual(status, 200)
            self.assertEqual(body["result"]["content"][0]["text"], "42")

    def test_tool_error_result_is_redacted_before_return(self):
        config = base_config(
            audit={
                "enabled": True,
                "database_path": ":memory:",
                "redact": True,
                "admin_roles": ["admin"],
            }
        )
        with GatewayHarness(config) as harness:
            sensitive_field = "pass" + "word"
            harness.gateway.upstreams["demo"].call_tool = lambda name, arguments: {
                "isError": True,
                sensitive_field: "must-not-return",
            }
            _, body = harness.post_mcp(call_tool_payload("demo__echo"))
            self.assertEqual(body["result"][sensitive_field], PLACEHOLDER)

    def test_oversized_body_is_rejected(self):
        config = base_config()
        config["server"] = dict(config["server"], max_body_bytes=256)
        with GatewayHarness(config) as harness:
            status, body = harness.post_mcp(
                call_tool_payload("demo__echo", {"text": "x" * 1000})
            )
            self.assertEqual(status, 413)
            self.assertIn("request body exceeds the configured limit", body["error"]["message"])
            self.assertIn("Next:", body["error"]["message"])

    def test_body_within_limit_is_accepted(self):
        config = base_config()
        config["server"] = dict(config["server"], max_body_bytes=4096)
        with GatewayHarness(config) as harness:
            status, body = harness.post_mcp(call_tool_payload("demo__echo", {"text": "ok"}))
            self.assertEqual(status, 200)
            self.assertEqual(body["result"]["content"][0]["text"], "ok")

    def test_two_upstreams_unified_catalog(self):
        config = base_config()
        second = dict(config["upstreams"][0])
        second["name"] = "tools"
        config["upstreams"] = [config["upstreams"][0], second]
        with GatewayHarness(config) as harness:
            status, body = harness.post_mcp({"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
            names = {t["name"] for t in body["result"]["tools"]}
            self.assertIn("demo__echo", names)
            self.assertIn("tools__echo", names)
            # A call routes to the right server by namespace prefix.
            _, echo = harness.post_mcp(call_tool_payload("tools__echo", {"text": "ok"}))
            self.assertEqual(echo["result"]["content"][0]["text"], "ok")

    def test_unsupported_http_method_is_actionable_json(self):
        with GatewayHarness(base_config()) as harness:
            status, body = http_request("PUT", harness.base_url + "/mcp", body={})

        self.assertEqual(status, 501)
        self.assertIn("Next:", body["error"])
        self.assertIn("POST", body["error"])

    def test_malformed_absolute_request_target_is_actionable_json(self):
        with GatewayHarness(base_config()) as harness:
            with socket.create_connection(harness.httpd.server_address, timeout=5) as client:
                client.sendall(
                    b"GET http://[ HTTP/1.1\r\n"
                    b"Host: localhost\r\n"
                    b"Connection: close\r\n\r\n"
                )
                chunks = []
                while True:
                    chunk = client.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)

        headers, raw_body = b"".join(chunks).split(b"\r\n\r\n", 1)
        body = json.loads(raw_body.decode("utf-8"))
        self.assertIn(b" 400 ", headers.split(b"\r\n", 1)[0])
        self.assertIn("request target is malformed", body["error"])
        self.assertIn("Next:", body["error"])

    def test_unexpected_component_failure_stays_inside_jsonrpc_boundary(self):
        with GatewayHarness(base_config()) as harness:
            def fail(message, identity):
                raise RuntimeError("internal detail must not leak")

            harness.gateway.handle = fail
            status, body = harness.post_mcp(
                {"jsonrpc": "2.0", "id": 91, "method": "ping"}
            )

        self.assertEqual(status, 200)
        self.assertEqual(body["error"]["code"], -32603)
        self.assertIn("Next:", body["error"]["message"])
        self.assertNotIn("internal detail", body["error"]["message"])


if __name__ == "__main__":
    unittest.main()
