import os
import unittest

from tests.helpers import GatewayHarness, base_config

from mcp_gateway.auth import (
    Authenticator,
    OAuth2Verifier,
    encode_jwt_hs256,
    sha256_hex,
)
from mcp_gateway.config import ApiKeyRecord


FIXED_NOW = 1000.0


def _clock():
    return FIXED_NOW


class ApiKeyAuthTest(unittest.TestCase):
    def setUp(self):
        self.auth = Authenticator(
            api_keys=[
                ApiKeyRecord("alice", sha256_hex("alice-key"), ("user",)),
                ApiKeyRecord("ops", sha256_hex("ops-key"), ("user", "admin")),
            ]
        )

    def test_api_key_header_success(self):
        identity, err = self.auth.authenticate({"X-API-Key": "alice-key"})
        self.assertIsNone(err)
        self.assertEqual(identity.client_id, "alice")
        self.assertEqual(identity.roles, ("user",))
        self.assertEqual(identity.auth_method, "api_key")

    def test_api_key_via_bearer(self):
        identity, err = self.auth.authenticate({"Authorization": "Bearer ops-key"})
        self.assertIsNone(err)
        self.assertEqual(identity.client_id, "ops")
        self.assertTrue(identity.has_role("admin"))

    def test_wrong_key_rejected(self):
        identity, err = self.auth.authenticate({"X-API-Key": "not-a-key"})
        self.assertIsNone(identity)
        self.assertIsNotNone(err)

    def test_missing_credentials(self):
        identity, err = self.auth.authenticate({})
        self.assertIsNone(identity)
        self.assertEqual(err, "missing credentials")


class OAuth2VerifierTest(unittest.TestCase):
    def setUp(self):
        self.secret = "shared-secret"
        self.verifier = OAuth2Verifier(
            secret=self.secret,
            issuer="https://issuer.example.com/",
            audience="mcp-gateway",
            leeway_seconds=0,
            clock=_clock,
        )

    def _token(self, **claims):
        payload = {
            "sub": "carol",
            "iss": "https://issuer.example.com/",
            "aud": "mcp-gateway",
            "exp": FIXED_NOW + 100,
            "roles": ["user"],
        }
        payload.update(claims)
        return encode_jwt_hs256(payload, self.secret)

    def test_valid_token(self):
        identity, err = self.verifier.verify(self._token())
        self.assertIsNone(err)
        self.assertEqual(identity.client_id, "carol")
        self.assertEqual(identity.roles, ("user",))
        self.assertEqual(identity.auth_method, "oauth2")

    def test_expired_token(self):
        identity, err = self.verifier.verify(self._token(exp=FIXED_NOW - 1))
        self.assertIsNone(identity)
        self.assertEqual(err, "token expired")

    def test_not_yet_valid_token(self):
        identity, err = self.verifier.verify(self._token(nbf=FIXED_NOW + 50))
        self.assertIsNone(identity)
        self.assertEqual(err, "token not yet valid")

    def test_bad_signature(self):
        forged = encode_jwt_hs256(
            {"sub": "carol", "iss": "https://issuer.example.com/", "aud": "mcp-gateway",
             "exp": FIXED_NOW + 100},
            "the-wrong-secret",
        )
        identity, err = self.verifier.verify(forged)
        self.assertIsNone(identity)
        self.assertEqual(err, "bad token signature")

    def test_issuer_mismatch(self):
        identity, err = self.verifier.verify(self._token(iss="https://evil.example.com/"))
        self.assertIsNone(identity)
        self.assertEqual(err, "issuer mismatch")

    def test_audience_mismatch(self):
        identity, err = self.verifier.verify(self._token(aud="some-other-service"))
        self.assertIsNone(identity)
        self.assertEqual(err, "audience mismatch")

    def test_audience_list_is_accepted(self):
        identity, err = self.verifier.verify(self._token(aud=["other", "mcp-gateway"]))
        self.assertIsNone(err)
        self.assertEqual(identity.client_id, "carol")

    def test_alg_none_is_rejected(self):
        import base64
        import json as _json

        def seg(obj):
            raw = _json.dumps(obj).encode("utf-8")
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

        forged = seg({"alg": "none", "typ": "JWT"}) + "." + seg({"sub": "carol"}) + "."
        identity, err = self.verifier.verify(forged)
        self.assertIsNone(identity)
        self.assertEqual(err, "unsupported token algorithm")

    def test_missing_subject_claim(self):
        identity, err = self.verifier.verify(self._token(sub=None))
        self.assertIsNone(identity)
        self.assertIn("sub", err)

    def test_roles_string_is_coerced(self):
        identity, err = self.verifier.verify(self._token(roles="admin"))
        self.assertIsNone(err)
        self.assertEqual(identity.roles, ("admin",))


def _api_key_config(raw_key="alice-key", client_id="alice", roles=("user",)):
    config = base_config()
    config["auth"] = {
        "enabled": True,
        "api_keys": [
            {"client_id": client_id, "key_sha256": sha256_hex(raw_key), "roles": list(roles)}
        ],
    }
    return config


class HttpAuthTest(unittest.TestCase):
    def test_missing_credentials_rejected(self):
        with GatewayHarness(_api_key_config()) as harness:
            status, body = harness.post_mcp(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
            )
            self.assertEqual(status, 401)
            self.assertEqual(body["error"]["code"], -32001)

    def test_wrong_key_rejected(self):
        with GatewayHarness(_api_key_config()) as harness:
            status, body = harness.post_mcp(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers={"X-API-Key": "wrong"},
            )
            self.assertEqual(status, 401)

    def test_valid_key_accepted(self):
        with GatewayHarness(_api_key_config()) as harness:
            status, body = harness.post_mcp(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers={"X-API-Key": "alice-key"},
            )
            self.assertEqual(status, 200)
            self.assertIn("tools", body["result"])

    def test_oauth2_bearer_end_to_end(self):
        secret = "e2e-jwt-secret"
        os.environ["MCP_GATEWAY_JWT_SECRET"] = secret
        try:
            config = base_config()
            config["auth"] = {
                "enabled": True,
                "api_keys": [],
                "oauth2": {
                    "enabled": True,
                    "issuer": "https://issuer.example.com/",
                    "audience": "mcp-gateway",
                    "hs256_secret_env": "MCP_GATEWAY_JWT_SECRET",
                },
            }
            token = encode_jwt_hs256(
                {
                    "sub": "dave",
                    "iss": "https://issuer.example.com/",
                    "aud": "mcp-gateway",
                    "exp": __import__("time").time() + 300,
                    "roles": ["user"],
                },
                secret,
            )
            with GatewayHarness(config) as harness:
                ok_status, ok_body = harness.post_mcp(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    headers={"Authorization": f"Bearer {token}"},
                )
                self.assertEqual(ok_status, 200)
                self.assertIn("tools", ok_body["result"])

                bad_status, _ = harness.post_mcp(
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    headers={"Authorization": "Bearer not.a.jwt"},
                )
                self.assertEqual(bad_status, 401)
        finally:
            os.environ.pop("MCP_GATEWAY_JWT_SECRET", None)


if __name__ == "__main__":
    unittest.main()
