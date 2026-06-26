import unittest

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
        with self.assertRaises(UpstreamError):
            self.upstream.call_tool("boom", {})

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


if __name__ == "__main__":
    unittest.main()
