"""Rate limiting and daily quotas, per client and per tool.

Short-term bursts are smoothed with a token bucket; sustained usage is capped
with a rolling daily quota. A call must satisfy the client's bucket, the tool's
bucket (when that tool has its own limit), and the client's daily quota. Nothing
is consumed unless every applicable limit has room, so a request blocked by one
limit does not erode the others.

The clock is injectable so the behaviour is fully deterministic under test.
"""

import threading
import time
from collections import deque
from dataclasses import dataclass

from .jsonrpc import QUOTA_EXCEEDED, RATE_LIMITED

SECONDS_PER_DAY = 86400


@dataclass(frozen=True)
class Decision:
    allowed: bool
    status: str = "ok"
    reason: str = None
    code: int = 0


_ALLOW = Decision(allowed=True, status="ok")


class _TokenBucket:
    __slots__ = ("rate", "capacity", "tokens", "updated", "_clock")

    def __init__(self, per_minute, burst, clock):
        self.rate = per_minute / 60.0
        self.capacity = float(burst)
        self.tokens = float(burst)
        self._clock = clock
        self.updated = clock()

    def _refill(self):
        now = self._clock()
        elapsed = now - self.updated
        if elapsed > 0:
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            self.updated = now

    def has_token(self):
        self._refill()
        return self.tokens >= 1.0

    def consume(self):
        self.tokens -= 1.0


class RateLimiter:
    def __init__(self, config, clock=time.time):
        self.enabled = config.enabled
        self._default = config.default
        self._per_client = config.per_client
        self._per_tool = config.per_tool
        self._quotas = config.quotas
        self._clock = clock
        self._lock = threading.Lock()
        self._client_buckets = {}
        self._tool_buckets = {}
        self._quota_events = {}

    def check(self, client_id, server, tool_name):
        if not self.enabled:
            return _ALLOW

        with self._lock:
            buckets = [self._client_bucket(client_id)]
            if tool_name in self._per_tool:
                buckets.append(self._tool_bucket(client_id, tool_name))

            quota_limit = self._quotas.get(client_id, {}).get("per_day")
            now = self._clock()
            quota_events = None
            if quota_limit is not None:
                quota_events = self._quota_events.setdefault(client_id, deque())
                cutoff = now - SECONDS_PER_DAY
                while quota_events and quota_events[0] <= cutoff:
                    quota_events.popleft()
                if len(quota_events) >= quota_limit:
                    return Decision(
                        False,
                        "quota_exceeded",
                        f"daily quota of {quota_limit} calls exceeded",
                        QUOTA_EXCEEDED,
                    )

            if not all(bucket.has_token() for bucket in buckets):
                return Decision(False, "rate_limited", "rate limit exceeded", RATE_LIMITED)

            for bucket in buckets:
                bucket.consume()
            if quota_events is not None:
                quota_events.append(now)
            return _ALLOW

    def _client_bucket(self, client_id):
        bucket = self._client_buckets.get(client_id)
        if bucket is None:
            rule = self._per_client.get(client_id, self._default)
            bucket = _TokenBucket(rule.per_minute, rule.burst, self._clock)
            self._client_buckets[client_id] = bucket
        return bucket

    def _tool_bucket(self, client_id, tool_name):
        key = (client_id, tool_name)
        bucket = self._tool_buckets.get(key)
        if bucket is None:
            rule = self._per_tool[tool_name]
            bucket = _TokenBucket(rule.per_minute, rule.burst, self._clock)
            self._tool_buckets[key] = bucket
        return bucket
