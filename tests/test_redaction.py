import unittest

from tests.helpers import REPO_ROOT  # noqa: F401

from mcp_gateway import redaction
from mcp_gateway.redaction import PLACEHOLDER, Redactor, redact, redact_text


class RedactByKeyTest(unittest.TestCase):
    def test_secret_named_keys_are_masked(self):
        out = redact(
            {
                "password": "hunter2",
                "api_key": "abc",
                "apiKey": "abc",
                "X-Api-Key": "abc",
                "authorization": "Bearer xyz",
                "access_key": "abc",
                "private_key": "abc",
                "client_secret": "abc",
                "session_token": "abc",
            }
        )
        for key in out:
            self.assertEqual(out[key], PLACEHOLDER, key)

    def test_non_secret_keys_preserved(self):
        out = redact({"name": "alice", "count": 3, "enabled": True, "city": "Tbilisi"})
        self.assertEqual(out, {"name": "alice", "count": 3, "enabled": True, "city": "Tbilisi"})

    def test_nested_structures(self):
        out = redact({"user": {"name": "bob", "token": "secret"}, "items": [{"secret": "x"}]})
        self.assertEqual(out["user"]["name"], "bob")
        self.assertEqual(out["user"]["token"], PLACEHOLDER)
        self.assertEqual(out["items"][0]["secret"], PLACEHOLDER)


class RedactByValueTest(unittest.TestCase):
    def test_jwt_masked(self):
        text = "header eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2lnbmF0dXJl tail"
        self.assertIn(PLACEHOLDER, redact_text(text))
        self.assertNotIn("eyJhbGci", redact_text(text))

    def test_bearer_token_masked(self):
        self.assertEqual(redact_text("Authorization: Bearer abcd1234efgh5678").count(PLACEHOLDER), 1)

    def test_aws_key_masked(self):
        self.assertIn(PLACEHOLDER, redact_text("key AKIAIOSFODNN7EXAMPLE here"))

    def test_vendor_prefixed_key_masked(self):
        self.assertNotIn("sk-live-3f9a2b8c7d6e5f4a", redact_text("api_key=sk-live-3f9a2b8c7d6e5f4a3b2c1d0e"))

    def test_long_hex_masked(self):
        self.assertIn(PLACEHOLDER, redact_text("digest 3f9a2b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a"))

    def test_benign_text_unchanged(self):
        text = "the quick brown fox jumps over 12 lazy dogs"
        self.assertEqual(redact_text(text), text)

    def test_pem_private_key_masked(self):
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOAIBAAKC\n-----END RSA PRIVATE KEY-----"
        self.assertEqual(redact_text(pem), PLACEHOLDER)


class RedactorToggleTest(unittest.TestCase):
    def test_disabled_redactor_passes_through(self):
        r = Redactor(enabled=False)
        self.assertEqual(r.redact({"password": "x"}), {"password": "x"})
        self.assertEqual(r.redact_text("Bearer abcd1234efgh5678"), "Bearer abcd1234efgh5678")

    def test_enabled_redactor_masks(self):
        r = Redactor(enabled=True)
        self.assertEqual(r.redact({"password": "x"})["password"], PLACEHOLDER)


if __name__ == "__main__":
    unittest.main()
