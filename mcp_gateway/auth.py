"""Authentication and per-client identity.

Two credential types are supported, both presented over the standard
``Authorization`` header (an ``X-API-Key`` header is accepted as an alias for the
API key form):

* API keys. The configuration stores only the SHA-256 digest of each key, so a
  leaked configuration file never exposes a usable credential. The raw key is
  hashed on every request and matched against the configured digests.
* OAuth2 bearer tokens. Presented as a signed JWT and verified locally with a
  shared HS256 secret. Standard claims (expiry, not-before, issuer, audience)
  are checked, and the client identity and roles are read from configurable
  claims.

Every successful authentication produces a :class:`ClientIdentity` that the rest
of the pipeline uses for policy, rate limiting, and audit attribution.
"""

import base64
import hashlib
import hmac
import json
import os
import time

from .errors import ConfigError
from .identity import ClientIdentity


def sha256_hex(value):
    """Return the lowercase hex SHA-256 digest of a string."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _header(headers, name):
    """Case-insensitive header lookup that works for dicts and HTTP messages."""
    getter = getattr(headers, "get", None)
    if getter is not None:
        value = getter(name)
        if value is not None:
            return value
    lowered = name.lower()
    try:
        for key, value in headers.items():
            if key.lower() == lowered:
                return value
    except AttributeError:
        pass
    return None


def _extract_credential(headers):
    """Pull a raw credential out of the request headers, or return None."""
    api_key = _header(headers, "X-API-Key")
    if api_key:
        return api_key.strip()
    authorization = _header(headers, "Authorization")
    if not authorization:
        return None
    scheme, _, credential = authorization.partition(" ")
    if scheme.lower() in ("bearer", "apikey") and credential:
        return credential.strip()
    return None


class Authenticator:
    def __init__(self, api_keys=(), oauth2=None):
        self._by_hash = {record.key_sha256: record for record in api_keys}
        self._oauth2 = oauth2

    def authenticate(self, headers):
        """Return ``(ClientIdentity, None)`` on success or ``(None, reason)``."""
        credential = _extract_credential(headers)
        if not credential:
            return None, "missing credentials"

        record = self._by_hash.get(sha256_hex(credential))
        if record is not None:
            return ClientIdentity(record.client_id, record.roles, "api_key"), None

        if self._oauth2 is not None:
            return self._oauth2.verify(credential)

        return None, "invalid credentials"


# -- OAuth2 bearer (JWT, HS256) -------------------------------------------


def _b64url_decode(segment):
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _b64url_encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def encode_jwt_hs256(payload, secret, headers=None):
    """Mint an HS256 JWT. Useful for issuing tokens and for tests."""
    header = {"alg": "HS256", "typ": "JWT"}
    if headers:
        header.update(headers)
    segments = [
        _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8")),
        _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")),
    ]
    signing_input = ".".join(segments).encode("ascii")
    signature = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    segments.append(_b64url_encode(signature))
    return ".".join(segments)


class OAuth2Verifier:
    def __init__(self, secret, issuer=None, audience=None, client_id_claim="sub",
                 roles_claim="roles", leeway_seconds=30, clock=time.time):
        self._secret = secret
        self._issuer = issuer
        self._audience = audience
        self._client_id_claim = client_id_claim
        self._roles_claim = roles_claim
        self._leeway = leeway_seconds
        self._clock = clock

    def verify(self, token):
        parts = token.split(".")
        if len(parts) != 3:
            return None, "malformed token"
        header_segment, payload_segment, signature_segment = parts
        try:
            header = json.loads(_b64url_decode(header_segment))
            payload = json.loads(_b64url_decode(payload_segment))
            signature = _b64url_decode(signature_segment)
        except (ValueError, json.JSONDecodeError):
            return None, "malformed token"

        if header.get("alg") != "HS256":
            return None, "unsupported token algorithm"

        signing_input = (header_segment + "." + payload_segment).encode("ascii")
        expected = hmac.new(
            self._secret.encode("utf-8"), signing_input, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(expected, signature):
            return None, "bad token signature"

        now = self._clock()
        exp = payload.get("exp")
        if exp is not None and now > float(exp) + self._leeway:
            return None, "token expired"
        nbf = payload.get("nbf")
        if nbf is not None and now < float(nbf) - self._leeway:
            return None, "token not yet valid"

        if self._issuer is not None and payload.get("iss") != self._issuer:
            return None, "issuer mismatch"
        if self._audience is not None and not _audience_matches(
            payload.get("aud"), self._audience
        ):
            return None, "audience mismatch"

        client_id = payload.get(self._client_id_claim)
        if not client_id:
            return None, f"token missing '{self._client_id_claim}' claim"

        roles = payload.get(self._roles_claim, [])
        if isinstance(roles, str):
            roles = [roles]
        if not isinstance(roles, list):
            roles = []

        return ClientIdentity(str(client_id), tuple(str(r) for r in roles), "oauth2"), None


def _audience_matches(claim, expected):
    if claim is None:
        return False
    if isinstance(claim, list):
        return expected in claim
    return claim == expected


def build_authenticator(auth_config):
    """Build an :class:`Authenticator` from a parsed ``AuthConfig``.

    The OAuth2 secret is read from the environment variable named in the config
    so the secret itself never lives in the configuration file.
    """
    oauth2 = None
    cfg = auth_config.oauth2
    if cfg is not None and cfg.enabled:
        secret = os.environ.get(cfg.hs256_secret_env)
        if not secret:
            raise ConfigError(
                f"oauth2 is enabled but environment variable "
                f"'{cfg.hs256_secret_env}' is empty"
            )
        oauth2 = OAuth2Verifier(
            secret=secret,
            issuer=cfg.issuer,
            audience=cfg.audience,
            client_id_claim=cfg.client_id_claim,
            roles_claim=cfg.roles_claim,
            leeway_seconds=cfg.leeway_seconds,
        )
    return Authenticator(api_keys=auth_config.api_keys, oauth2=oauth2)
