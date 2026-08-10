import unittest

from tests.helpers import GatewayHarness, base_config

from mcp_gateway.auth import sha256_hex
from mcp_gateway.config import from_dict
from mcp_gateway.ratelimit import RateLimiter


class FakeClock:
    def __init__(self, start=1000.0):
        self.now = float(start)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def limiter(rate_limits_dict, clock):
    cfg = from_dict({"upstreams": [], "rate_limits": rate_limits_dict})
    return RateLimiter(cfg.rate_limits, clock=clock)


class RateLimiterTest(unittest.TestCase):
    def test_disabled_always_allows(self):
        clock = FakeClock()
        lim = limiter({"enabled": False, "default": {"per_minute": 1, "burst": 1}}, clock)
        for _ in range(100):
            self.assertTrue(lim.check("alice", "demo", "demo__echo").allowed)

    def test_burst_then_block(self):
        clock = FakeClock()
        lim = limiter({"default": {"per_minute": 60, "burst": 2}}, clock)
        self.assertTrue(lim.check("alice", "demo", "demo__echo").allowed)
        self.assertTrue(lim.check("alice", "demo", "demo__echo").allowed)
        blocked = lim.check("alice", "demo", "demo__echo")
        self.assertFalse(blocked.allowed)
        self.assertEqual(blocked.status, "rate_limited")

    def test_refill_over_time(self):
        clock = FakeClock()
        lim = limiter({"default": {"per_minute": 60, "burst": 1}}, clock)
        self.assertTrue(lim.check("alice", "demo", "demo__echo").allowed)
        self.assertFalse(lim.check("alice", "demo", "demo__echo").allowed)
        clock.advance(1.0)  # one token per second at 60 per minute
        self.assertTrue(lim.check("alice", "demo", "demo__echo").allowed)

    def test_per_client_override(self):
        clock = FakeClock()
        lim = limiter(
            {
                "default": {"per_minute": 60, "burst": 1},
                "per_client": {"vip": {"per_minute": 60, "burst": 3}},
            },
            clock,
        )
        # A normal client falls back to the default burst of one.
        self.assertTrue(lim.check("normal", "demo", "demo__echo").allowed)
        self.assertFalse(lim.check("normal", "demo", "demo__echo").allowed)
        # vip gets three before blocking
        self.assertTrue(lim.check("vip", "demo", "demo__echo").allowed)
        self.assertTrue(lim.check("vip", "demo", "demo__echo").allowed)
        self.assertTrue(lim.check("vip", "demo", "demo__echo").allowed)
        self.assertFalse(lim.check("vip", "demo", "demo__echo").allowed)

    def test_per_tool_bucket_is_independent(self):
        clock = FakeClock()
        lim = limiter(
            {
                "default": {"per_minute": 60, "burst": 5},
                "per_tool": {"demo__add": {"per_minute": 60, "burst": 1}},
            },
            clock,
        )
        # The add tool has its own small bucket.
        self.assertTrue(lim.check("alice", "demo", "demo__add").allowed)
        self.assertFalse(lim.check("alice", "demo", "demo__add").allowed)
        # echo is limited only by the generous client bucket.
        for _ in range(4):
            self.assertTrue(lim.check("alice", "demo", "demo__echo").allowed)

    def test_blocked_call_does_not_consume_other_buckets(self):
        clock = FakeClock()
        lim = limiter(
            {
                "default": {"per_minute": 60, "burst": 5},
                "per_tool": {"demo__add": {"per_minute": 60, "burst": 1}},
            },
            clock,
        )
        self.assertTrue(lim.check("alice", "demo", "demo__add").allowed)  # client now at 4
        # This is blocked by the tool bucket; it must not spend a client token.
        self.assertFalse(lim.check("alice", "demo", "demo__add").allowed)
        # Four echo calls should still succeed (client bucket had four left).
        allowed = [lim.check("alice", "demo", "demo__echo").allowed for _ in range(4)]
        self.assertEqual(allowed, [True, True, True, True])
        self.assertFalse(lim.check("alice", "demo", "demo__echo").allowed)

    def test_daily_quota(self):
        clock = FakeClock()
        lim = limiter(
            {"default": {"per_minute": 600, "burst": 100}, "quotas": {"alice": {"per_day": 2}}},
            clock,
        )
        self.assertTrue(lim.check("alice", "demo", "demo__echo").allowed)
        self.assertTrue(lim.check("alice", "demo", "demo__echo").allowed)
        blocked = lim.check("alice", "demo", "demo__echo")
        self.assertFalse(blocked.allowed)
        self.assertEqual(blocked.status, "quota_exceeded")
        # The next day resets the quota.
        clock.advance(86400)
        self.assertTrue(lim.check("alice", "demo", "demo__echo").allowed)

    def test_daily_quota_uses_a_rolling_window(self):
        clock = FakeClock(start=86399)
        lim = limiter(
            {
                "default": {"per_minute": 600, "burst": 100},
                "quotas": {"alice": {"per_day": 1}},
            },
            clock,
        )
        self.assertTrue(lim.check("alice", "demo", "demo__echo").allowed)
        clock.advance(2)
        self.assertFalse(lim.check("alice", "demo", "demo__echo").allowed)
        clock.advance(86398)
        self.assertTrue(lim.check("alice", "demo", "demo__echo").allowed)


def _rate_limited_config():
    config = base_config()
    config["auth"] = {
        "enabled": True,
        "api_keys": [
            {"client_id": "alice", "key_sha256": sha256_hex("alice-key"), "roles": ["user"]}
        ],
    }
    config["rate_limits"] = {"enabled": True, "default": {"per_minute": 60, "burst": 1}}
    return config


class RateLimitHttpTest(unittest.TestCase):
    def test_second_rapid_call_is_rate_limited(self):
        with GatewayHarness(_rate_limited_config()) as harness:
            payload = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "demo__echo", "arguments": {"text": "x"}},
            }
            first_status, first = harness.post_mcp(payload, headers={"X-API-Key": "alice-key"})
            second_status, second = harness.post_mcp(payload, headers={"X-API-Key": "alice-key"})
            self.assertIn("result", first)
            self.assertEqual(second["error"]["code"], -32003)


if __name__ == "__main__":
    unittest.main()
