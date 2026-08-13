import unittest
import sys

from tests.helpers import REPO_ROOT, base_config

from mcp_gateway.config import from_dict
from mcp_gateway.errors import UpstreamError
from mcp_gateway.upstream import StdioUpstream


class StdioUpstreamTest(unittest.TestCase):
    def setUp(self):
        self.cfg = from_dict(base_config()).upstreams[0]
        self.upstream = StdioUpstream(self.cfg, timeout=10)
        self.upstream.start()

    def tearDown(self):
        self.upstream.stop()

    def test_handshake_populated_server_info(self):
        self.assertIsNotNone(self.upstream.server_info)
        self.assertEqual(self.upstream.server_info.get("name"), "stub-upstream")

    def test_list_tools(self):
        names = {t["name"] for t in self.upstream.list_tools()}
        self.assertEqual(names, {"echo", "add", "reveal_token", "boom"})

    def test_call_tool_echo(self):
        result = self.upstream.call_tool("echo", {"text": "hello"})
        self.assertEqual(result["content"][0]["text"], "hello")

    def test_call_tool_add(self):
        result = self.upstream.call_tool("add", {"a": 2, "b": 3})
        self.assertEqual(result["content"][0]["text"], "5")

    def test_upstream_error_propagates(self):
        with self.assertRaises(UpstreamError) as caught:
            self.upstream.call_tool("boom", {})
        self.assertIn("Next:", str(caught.exception))

    def test_concurrent_calls_are_demultiplexed(self):
        import threading

        results = {}

        def worker(index):
            out = self.upstream.call_tool("echo", {"text": str(index)})
            results[index] = out["content"][0]["text"]

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(results, {i: str(i) for i in range(20)})


class PaginatedCatalogTest(unittest.TestCase):
    def test_list_tools_follows_every_page(self):
        cfg = from_dict(base_config()).upstreams[0]
        upstream = StdioUpstream(cfg)
        calls = []

        def request(method, params):
            calls.append((method, params))
            if not params:
                return {"tools": [{"name": "first"}], "nextCursor": "page-2"}
            return {"tools": [{"name": "second"}]}

        upstream._request = request
        self.assertEqual(
            [tool["name"] for tool in upstream.list_tools()], ["first", "second"]
        )
        self.assertEqual(
            calls, [("tools/list", {}), ("tools/list", {"cursor": "page-2"})]
        )

    def test_list_tools_rejects_a_cursor_loop(self):
        cfg = from_dict(base_config()).upstreams[0]
        upstream = StdioUpstream(cfg)
        upstream._request = lambda method, params: {
            "tools": [],
            "nextCursor": "same-page",
        }
        with self.assertRaises(UpstreamError) as caught:
            upstream.list_tools()
        self.assertIn("Next:", str(caught.exception))

    def test_list_tools_rejects_a_non_object_result(self):
        cfg = from_dict(base_config()).upstreams[0]
        upstream = StdioUpstream(cfg)
        upstream._request = lambda method, params: []

        with self.assertRaises(UpstreamError) as caught:
            upstream.list_tools()

        self.assertIn("tools/list result is not an object", str(caught.exception))
        self.assertIn("Next:", str(caught.exception))

    def test_list_tools_rejects_a_malformed_tools_field(self):
        cfg = from_dict(base_config()).upstreams[0]
        upstream = StdioUpstream(cfg)
        upstream._request = lambda method, params: {"tools": "not-a-list"}

        with self.assertRaises(UpstreamError) as caught:
            upstream.list_tools()

        self.assertIn("field 'tools' is not a list", str(caught.exception))
        self.assertIn("Next:", str(caught.exception))

    def test_call_tool_rejects_a_non_object_result(self):
        cfg = from_dict(base_config()).upstreams[0]
        upstream = StdioUpstream(cfg)
        upstream._request = lambda method, params: []

        with self.assertRaises(UpstreamError) as caught:
            upstream.call_tool("echo", {})

        self.assertIn("tools/call result is not an object", str(caught.exception))
        self.assertIn("Next:", str(caught.exception))


class MalformedExternalUpstreamTest(unittest.TestCase):
    def test_non_object_stdio_response_is_actionable_without_a_reader_traceback(self):
        config = base_config()
        config["upstreams"][0] = {
            "name": "malformed",
            "transport": "stdio",
            "command": sys.executable,
            "args": [
                "-u",
                "-c",
                "import sys; sys.stdin.readline(); print('[]', flush=True)",
            ],
            "enabled": True,
        }
        upstream = StdioUpstream(from_dict(config).upstreams[0], timeout=2)
        try:
            with self.assertRaises(UpstreamError) as caught:
                upstream.start()
        finally:
            upstream.stop()

        self.assertIn("invalid MCP response", str(caught.exception))
        self.assertIn("not an object", str(caught.exception))
        self.assertIn("Next:", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
