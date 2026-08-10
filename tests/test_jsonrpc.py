import unittest

from tests.helpers import REPO_ROOT  # noqa: F401  (ensures package import path)

from mcp_gateway import jsonrpc


class JsonRpcTest(unittest.TestCase):
    def test_success_shape(self):
        msg = jsonrpc.success(7, {"ok": True})
        self.assertEqual(msg, {"jsonrpc": "2.0", "id": 7, "result": {"ok": True}})

    def test_error_shape_without_data(self):
        msg = jsonrpc.error(7, jsonrpc.FORBIDDEN, "no")
        self.assertEqual(msg["error"]["code"], jsonrpc.FORBIDDEN)
        self.assertIn("no", msg["error"]["message"])
        self.assertIn("Next:", msg["error"]["message"])
        self.assertNotIn("data", msg["error"])

    def test_error_shape_with_data(self):
        msg = jsonrpc.error(1, jsonrpc.RATE_LIMITED, "slow down", data={"retry": 5})
        self.assertEqual(msg["error"]["data"], {"retry": 5})
        self.assertIn("Next:", msg["error"]["message"])

    def test_every_known_error_code_has_a_next_action(self):
        codes = (
            jsonrpc.PARSE_ERROR,
            jsonrpc.INVALID_REQUEST,
            jsonrpc.METHOD_NOT_FOUND,
            jsonrpc.INVALID_PARAMS,
            jsonrpc.INTERNAL_ERROR,
            jsonrpc.UNAUTHORIZED,
            jsonrpc.FORBIDDEN,
            jsonrpc.RATE_LIMITED,
            jsonrpc.QUOTA_EXCEEDED,
            jsonrpc.UPSTREAM_ERROR,
        )
        for code in codes:
            with self.subTest(code=code):
                message = jsonrpc.error(1, code, "failure")["error"]["message"]
                self.assertIn("Next:", message)

    def test_request_is_notification_when_no_id(self):
        note = jsonrpc.request("notifications/initialized")
        self.assertTrue(jsonrpc.is_notification(note))
        call = jsonrpc.request("ping", msg_id=3)
        self.assertFalse(jsonrpc.is_notification(call))

    def test_gateway_codes_are_distinct(self):
        codes = {
            jsonrpc.UNAUTHORIZED,
            jsonrpc.FORBIDDEN,
            jsonrpc.RATE_LIMITED,
            jsonrpc.QUOTA_EXCEEDED,
            jsonrpc.UPSTREAM_ERROR,
        }
        self.assertEqual(len(codes), 5)


if __name__ == "__main__":
    unittest.main()
