import base64
import json
import os
import tempfile
import unittest

from tests.helpers import GatewayHarness, base_config
from tests.rsa_fixture import jwks_document, sign_jwt_rs256

from mcp_gateway.auth import (
    Authenticator,
    JwksKeyStore,
    OAuth2Verifier,
    encode_jwt_hs256,
    rsa_pkcs1_v15_sha256_verify,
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

    def test_non_object_header_is_rejected_without_an_exception(self):
        def segment(value):
            return (
                base64.urlsafe_b64encode(json.dumps(value).encode("utf-8"))
                .rstrip(b"=")
                .decode("ascii")
            )

        token = segment([]) + "." + segment({"sub": "carol"}) + "."
        identity, err = self.verifier.verify(token)

        self.assertIsNone(identity)
        self.assertEqual(err, "malformed token")

    def test_invalid_numeric_date_claims_are_rejected_without_an_exception(self):
        for claim, value in (("exp", "tomorrow"), ("nbf", float("nan"))):
            with self.subTest(claim=claim):
                identity, err = self.verifier.verify(self._token(**{claim: value}))
                self.assertIsNone(identity)
                self.assertIn(claim, err)


class OAuth2Rs256Test(unittest.TestCase):
    def setUp(self):
        store = JwksKeyStore(lambda: jwks_document("test-key-1"), clock=_clock)
        self.verifier = OAuth2Verifier(
            algorithm="RS256",
            key_store=store,
            issuer="https://issuer.example.com/",
            audience="mcp-gateway",
            leeway_seconds=0,
            clock=_clock,
        )

    def _token(self, kid="test-key-1", **claims):
        payload = {
            "sub": "carol",
            "iss": "https://issuer.example.com/",
            "aud": "mcp-gateway",
            "exp": FIXED_NOW + 100,
            "roles": ["user"],
        }
        payload.update(claims)
        return sign_jwt_rs256(payload, kid=kid)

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

    def test_unknown_kid_rejected(self):
        identity, err = self.verifier.verify(self._token(kid="rotated-out"))
        self.assertIsNone(identity)
        self.assertEqual(err, "bad token signature")

    def test_tampered_payload_rejected(self):
        header, payload, signature = self._token().split(".")
        body = json.loads(base64.urlsafe_b64decode(payload + "=="))
        body["sub"] = "mallory"
        forged_payload = (
            base64.urlsafe_b64encode(json.dumps(body).encode("utf-8"))
            .rstrip(b"=")
            .decode("ascii")
        )
        identity, err = self.verifier.verify(f"{header}.{forged_payload}.{signature}")
        self.assertIsNone(identity)
        self.assertEqual(err, "bad token signature")

    def test_hs256_token_rejected_under_rs256(self):
        # Algorithm-confusion defence: a token claiming HS256 must not be
        # accepted by an RS256 verifier, even though both are JWTs.
        forged = encode_jwt_hs256({"sub": "carol"}, "any-secret")
        identity, err = self.verifier.verify(forged)
        self.assertIsNone(identity)
        self.assertEqual(err, "unsupported token algorithm")

    def test_kid_selected_among_multiple_keys(self):
        store = JwksKeyStore(lambda: jwks_document("key-a", "key-b"), clock=_clock)
        verifier = OAuth2Verifier(
            algorithm="RS256", key_store=store, leeway_seconds=0, clock=_clock
        )
        token = sign_jwt_rs256({"sub": "carol", "exp": FIXED_NOW + 100}, kid="key-b")
        identity, err = verifier.verify(token)
        self.assertIsNone(err)
        self.assertEqual(identity.client_id, "carol")


class RsaVerifyPrimitiveTest(unittest.TestCase):
    def test_rejects_signature_of_wrong_length(self):
        from tests.rsa_fixture import RSA_E, RSA_N

        self.assertFalse(rsa_pkcs1_v15_sha256_verify(RSA_N, RSA_E, b"\x00", b"msg"))


class JwksKeyStoreTest(unittest.TestCase):
    def test_document_cached_until_ttl(self):
        calls = []

        def loader():
            calls.append(1)
            return jwks_document("k1")

        store = JwksKeyStore(loader, cache_seconds=300, clock=_clock)
        self.assertIsNotNone(store.get("k1"))
        self.assertIsNotNone(store.get("k1"))
        self.assertEqual(len(calls), 1)

    def test_unknown_kid_triggers_refresh_after_rotation(self):
        now = [1000.0]
        published = ["old"]

        def clock():
            return now[0]

        def loader():
            return jwks_document(published[0])

        store = JwksKeyStore(loader, cache_seconds=300, clock=clock)
        self.assertIsNotNone(store.get("old"))
        published[0] = "new"  # the issuer rotated its signing key
        now[0] += 60  # past the minimum refresh interval
        self.assertIsNotNone(store.get("new"))

    def test_failed_fetch_keeps_known_keys(self):
        now = [1000.0]
        fail = [False]

        def clock():
            return now[0]

        def loader():
            if fail[0]:
                raise OSError("issuer unreachable")
            return jwks_document("k1")

        store = JwksKeyStore(loader, cache_seconds=10, clock=clock)
        self.assertIsNotNone(store.get("k1"))
        fail[0] = True
        now[0] += 100  # force a refresh attempt that will fail
        self.assertIsNotNone(store.get("k1"))

    def test_non_object_document_reports_an_actionable_failure(self):
        store = JwksKeyStore(lambda: [{"not": "a JWKS object"}], clock=_clock)
        verifier = OAuth2Verifier(
            algorithm="RS256", key_store=store, leeway_seconds=0, clock=_clock
        )
        token = sign_jwt_rs256({"sub": "carol", "exp": FIXED_NOW + 100})

        identity, err = verifier.verify(token)

        self.assertIsNone(identity)
        self.assertIn("key set", err)
        self.assertIn("JWKS path or URL", err)
        self.assertIn("Next:", err)

    def test_initial_fetch_failure_reports_an_actionable_failure(self):
        def unavailable():
            raise OSError("issuer unreachable")

        store = JwksKeyStore(unavailable, clock=_clock)
        verifier = OAuth2Verifier(
            algorithm="RS256", key_store=store, leeway_seconds=0, clock=_clock
        )
        token = sign_jwt_rs256({"sub": "carol", "exp": FIXED_NOW + 100})

        identity, err = verifier.verify(token)

        self.assertIsNone(identity)
        self.assertIn("key set", err)
        self.assertIn("Next:", err)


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

    def test_oauth2_rs256_jwks_file_end_to_end(self):
        with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        ) as fh:
            json.dump(jwks_document("test-key-1"), fh)
            jwks_path = fh.name
        try:
            config = base_config()
            config["auth"] = {
                "enabled": True,
                "api_keys": [],
                "oauth2": {
                    "enabled": True,
                    "algorithm": "RS256",
                    "issuer": "https://issuer.example.com/",
                    "audience": "mcp-gateway",
                    "jwks_path": jwks_path,
                },
            }
            token = sign_jwt_rs256(
                {
                    "sub": "erin",
                    "iss": "https://issuer.example.com/",
                    "aud": "mcp-gateway",
                    "exp": __import__("time").time() + 300,
                    "roles": ["user"],
                }
            )
            with GatewayHarness(config) as harness:
                ok_status, ok_body = harness.post_mcp(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    headers={"Authorization": f"Bearer {token}"},
                )
                self.assertEqual(ok_status, 200)
                self.assertIn("tools", ok_body["result"])

                forged = encode_jwt_hs256({"sub": "erin"}, "guessed-secret")
                bad_status, _ = harness.post_mcp(
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    headers={"Authorization": f"Bearer {forged}"},
                )
                self.assertEqual(bad_status, 401)
        finally:
            os.unlink(jwks_path)

    def test_unavailable_jwks_is_an_actionable_http_error(self):
        config = base_config()
        config["auth"] = {
            "enabled": True,
            "api_keys": [],
            "oauth2": {
                "enabled": True,
                "algorithm": "RS256",
                "jwks_path": "/path/that/does/not/exist/mcp-gateway-jwks.json",
            },
        }
        token = sign_jwt_rs256({"sub": "erin", "exp": __import__("time").time() + 300})

        with GatewayHarness(config) as harness:
            status, body = harness.post_mcp(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers={"Authorization": f"Bearer {token}"},
            )

        self.assertEqual(status, 401)
        self.assertIn("JWKS path or URL", body["error"]["message"])
        self.assertIn("Next:", body["error"]["message"])


if __name__ == "__main__":
    unittest.main()
