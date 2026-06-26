import unittest

from tests.helpers import GatewayHarness, base_config, call_tool_payload


class PassthroughTest(unittest.TestCase):
    def test_healthz(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.get("/healthz")
            self.assertEqual(status, 200)
            self.assertEqual(body, {"status": "ok"})

    def test_initialize(self):
        with GatewayHarness(base_config()) as harness:
            status, body = harness.post_mcp(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
            )
            self.assertEqual(status, 200)
            self.assertEqual(body["result"]["serverInfo"]["name"], "mcp-gateway")
            self.assertIn("tools", body["result"]["capabilities"])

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

    def test_oversized_body_is_rejected(self):
        config = base_config()
        config["server"] = dict(config["server"], max_body_bytes=256)
        with GatewayHarness(config) as harness:
            status, body = harness.post_mcp(
                call_tool_payload("demo__echo", {"text": "x" * 1000})
            )
            self.assertEqual(status, 413)
            self.assertEqual(body["error"]["message"], "request body exceeds the configured limit")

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


if __name__ == "__main__":
    unittest.main()
