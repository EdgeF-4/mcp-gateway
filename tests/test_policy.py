import unittest

from tests.helpers import GatewayHarness, base_config

from mcp_gateway.auth import sha256_hex
from mcp_gateway.config import from_dict
from mcp_gateway.identity import ClientIdentity
from mcp_gateway.policy import PolicyEngine


def engine(policy_dict, separator="__"):
    cfg = from_dict({"upstreams": [], "policy": policy_dict})
    return PolicyEngine(cfg.policy, separator)


ALICE = ClientIdentity("alice", ("user",))
BOB = ClientIdentity("bob", ("user",))
ADMIN = ClientIdentity("root", ("user", "admin"))


class PolicyEngineTest(unittest.TestCase):
    def test_default_deny_blocks_everything(self):
        eng = engine({"default": "deny", "rules": []})
        self.assertFalse(eng.allows(ALICE, "demo", "echo"))

    def test_default_allow_permits_everything(self):
        eng = engine({"default": "allow", "rules": []})
        self.assertTrue(eng.allows(ALICE, "demo", "echo"))

    def test_client_allow_list(self):
        eng = engine(
            {"default": "deny", "rules": [{"client_id": "alice", "allow": ["demo__echo"]}]}
        )
        self.assertTrue(eng.allows(ALICE, "demo", "echo"))
        self.assertFalse(eng.allows(ALICE, "demo", "add"))
        self.assertFalse(eng.allows(BOB, "demo", "echo"))

    def test_deny_takes_precedence_over_allow(self):
        eng = engine(
            {
                "default": "deny",
                "rules": [{"client_id": "alice", "allow": ["demo__*"], "deny": ["demo__boom"]}],
            }
        )
        self.assertTrue(eng.allows(ALICE, "demo", "echo"))
        self.assertFalse(eng.allows(ALICE, "demo", "boom"))

    def test_role_based_rule(self):
        eng = engine(
            {"default": "deny", "rules": [{"roles": ["admin"], "allow": ["demo__*"]}]}
        )
        self.assertTrue(eng.allows(ADMIN, "demo", "boom"))
        self.assertFalse(eng.allows(ALICE, "demo", "boom"))

    def test_wildcard_client_targets_everyone(self):
        eng = engine(
            {"default": "deny", "rules": [{"client_id": "*", "allow": ["demo__echo"]}]}
        )
        self.assertTrue(eng.allows(ALICE, "demo", "echo"))
        self.assertTrue(eng.allows(BOB, "demo", "echo"))
        self.assertFalse(eng.allows(BOB, "demo", "add"))

    def test_glob_patterns(self):
        eng = engine(
            {"default": "deny", "rules": [{"client_id": "alice", "allow": ["demo__read_*"]}]}
        )
        self.assertTrue(eng.allows(ALICE, "demo", "read_file"))
        self.assertFalse(eng.allows(ALICE, "demo", "write_file"))

    def test_global_deny_rule_overrides_allow_rule(self):
        eng = engine(
            {
                "default": "deny",
                "rules": [
                    {"client_id": "alice", "allow": ["demo__*"]},
                    {"deny": ["demo__boom"]},
                ],
            }
        )
        self.assertTrue(eng.allows(ALICE, "demo", "echo"))
        self.assertFalse(eng.allows(ALICE, "demo", "boom"))


def _policy_config():
    config = base_config()
    config["auth"] = {
        "enabled": True,
        "api_keys": [
            {"client_id": "alice", "key_sha256": sha256_hex("alice-key"), "roles": ["user"]}
        ],
    }
    config["policy"] = {
        "default": "deny",
        "rules": [{"client_id": "alice", "allow": ["demo__echo"]}],
    }
    return config


class PolicyHttpTest(unittest.TestCase):
    def test_catalog_only_shows_allowed_tools(self):
        with GatewayHarness(_policy_config()) as harness:
            status, body = harness.post_mcp(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers={"X-API-Key": "alice-key"},
            )
            self.assertEqual(status, 200)
            names = {t["name"] for t in body["result"]["tools"]}
            self.assertEqual(names, {"demo__echo"})

    def test_allowed_tool_call_succeeds(self):
        with GatewayHarness(_policy_config()) as harness:
            status, body = harness.post_mcp(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "demo__echo", "arguments": {"text": "hi"}},
                },
                headers={"X-API-Key": "alice-key"},
            )
            self.assertEqual(body["result"]["content"][0]["text"], "hi")

    def test_denied_tool_call_is_forbidden(self):
        with GatewayHarness(_policy_config()) as harness:
            status, body = harness.post_mcp(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "demo__add", "arguments": {"a": 1, "b": 2}},
                },
                headers={"X-API-Key": "alice-key"},
            )
            self.assertEqual(status, 200)
            self.assertEqual(body["error"]["code"], -32002)


if __name__ == "__main__":
    unittest.main()
