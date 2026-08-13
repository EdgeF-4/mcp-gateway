import os
import tempfile
import unittest

from tests.helpers import REPO_ROOT  # noqa: F401

from mcp_gateway.audit import AuditLog
from mcp_gateway.errors import AuditError
from mcp_gateway.identity import ClientIdentity
from mcp_gateway.redaction import PLACEHOLDER, Redactor


class FakeClock:
    def __init__(self, start=1_000_000.0):
        self.now = float(start)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class AuditLogTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.clock = FakeClock()
        self.audit = AuditLog(
            os.path.join(self.tmp.name, "audit.db"),
            redactor=Redactor(enabled=True),
            admin_roles=("admin",),
            clock=self.clock,
        )

    def tearDown(self):
        self.audit.close()
        self.tmp.cleanup()

    def test_record_and_query(self):
        self.audit.record("alice", "demo", "echo", {"text": "hi"}, "ok", 5, None)
        events = self.audit.query()
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event["client_id"], "alice")
        self.assertEqual(event["tool"], "echo")
        self.assertEqual(event["status"], "ok")
        self.assertEqual(event["arguments"], {"text": "hi"})

    def test_arguments_are_redacted_on_disk(self):
        self.audit.record(
            "alice", "demo", "echo", {"text": "hi", "api_key": "sk-live-secret"}, "ok", 1, None
        )
        event = self.audit.query()[0]
        self.assertEqual(event["arguments"]["text"], "hi")
        self.assertEqual(event["arguments"]["api_key"], PLACEHOLDER)

    def test_error_text_is_redacted(self):
        self.audit.record(
            "alice", "demo", "boom", {}, "error", 2, "failed with token=abcdef1234567890abcd"
        )
        event = self.audit.query()[0]
        self.assertIn(PLACEHOLDER, event["error"])

    def test_filter_by_status_and_tool(self):
        self.audit.record("alice", "demo", "echo", {}, "ok", 1, None)
        self.audit.record("alice", "demo", "boom", {}, "error", 1, "x")
        self.audit.record("bob", "demo", "echo", {}, "denied", 0, "policy")
        self.assertEqual(len(self.audit.query(filters={"status": "ok"})), 1)
        self.assertEqual(len(self.audit.query(filters={"tool": "echo"})), 2)
        self.assertEqual(len(self.audit.query(filters={"client": "bob"})), 1)

    def test_filter_by_time_window(self):
        self.audit.record("alice", "demo", "echo", {}, "ok", 1, None)
        self.clock.advance(100)
        self.audit.record("alice", "demo", "echo", {}, "ok", 1, None)
        since = self.audit.query(filters={"since": self.clock.now - 1})
        self.assertEqual(len(since), 1)

    def test_limit(self):
        for index in range(10):
            self.audit.record("alice", "demo", "echo", {"i": index}, "ok", 1, None)
        self.assertEqual(len(self.audit.query(limit=3)), 3)

    def test_is_admin(self):
        self.assertTrue(self.audit.is_admin(ClientIdentity("x", ("user", "admin"))))
        self.assertFalse(self.audit.is_admin(ClientIdentity("y", ("user",))))

    def test_closed_store_read_is_actionable(self):
        self.audit.close()

        with self.assertRaises(AuditError) as caught:
            self.audit.query()

        self.assertIn("audit store read failed", str(caught.exception))
        self.assertIn("Next:", str(caught.exception))

    def test_closed_store_write_is_actionable_and_warns_about_replay(self):
        self.audit.close()

        with self.assertRaises(AuditError) as caught:
            self.audit.record("alice", "demo", "echo", {}, "ok", 1, None)

        self.assertIn("audit store write failed", str(caught.exception))
        self.assertIn("may already have run", str(caught.exception))
        self.assertIn("Next:", str(caught.exception))

    def test_corrupt_or_non_database_startup_is_actionable(self):
        with self.assertRaises(AuditError) as caught:
            AuditLog("/dev/null", redactor=Redactor(enabled=True))

        self.assertIn("could not be initialised", str(caught.exception))
        self.assertIn("Next:", str(caught.exception))

    def test_invalid_database_path_value_is_actionable(self):
        with self.assertRaises(AuditError) as caught:
            AuditLog("bad\u0000path", redactor=Redactor(enabled=True))

        self.assertIn("could not be initialised", str(caught.exception))
        self.assertIn("Next:", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
