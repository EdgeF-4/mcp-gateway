"""Authentication and per-client identity.

Two credential types are supported, both presented over the standard
``Authorization`` header (an ``X-API-Key`` header is accepted as an alias for the
API key form):

* API keys. The configuration stores only the SHA-256 digest of each key, so a
  leaked configuration file never exposes a usable credential. The raw key is
  hashed on every request and matched against the configured digests.
* OAuth2 bearer tokens. Presented as a signed JWT and verified locally. Two
  signing schemes are supported: HS256 with a shared secret, and RS256 with a
  public key resolved from a JWKS document (a file or an issuer endpoint),
  selected by the token's ``kid``. The expected algorithm is pinned, so a token
  cannot downgrade or cross over to the other scheme. Standard claims (expiry,
  not-before, issuer, audience) are checked, and the client identity and roles
  are read from configurable claims.

Every successful authentication produces a :class:`ClientIdentity` that the rest
of the pipeline uses for policy, rate limiting, and audit attribution.
"""

import base64
import hashlib
import hmac
import json
import math
import os
import threading
import time
import urllib.request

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


# -- OAuth2 bearer (JWT) --------------------------------------------------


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


# RSASSA-PKCS1-v1_5 verification, done with integer math so the gateway keeps
# its zero-dependency footprint. The DER prefix below is the fixed DigestInfo
# header for SHA-256 from RFC 8017, section 9.2.
_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def rsa_pkcs1_v15_sha256_verify(n, e, signature, message):
    """Verify an RSASSA-PKCS1-v1_5 SHA-256 signature given the public ``(n, e)``."""
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    recovered = pow(s, e, n).to_bytes(k, "big")
    suffix = _SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(message).digest()
    padding_len = k - 3 - len(suffix)
    if padding_len < 8:
        return False
    expected = b"\x00\x01" + b"\xff" * padding_len + b"\x00" + suffix
    return hmac.compare_digest(recovered, expected)


def _jwk_to_rsa_public(jwk):
    """Extract an RSA public ``(n, e)`` pair from a JWK."""
    n = int.from_bytes(_b64url_decode(jwk["n"]), "big")
    e = int.from_bytes(_b64url_decode(jwk["e"]), "big")
    if n <= 0 or e <= 0:
        raise ValueError("RSA modulus and exponent must be positive")
    return n, e


class JwksKeyStore:
    """Resolve RSA public keys from a JWKS document, cached and keyed by ``kid``.

    The document is fetched through an injectable loader (a local file or an
    issuer endpoint), cached for a configurable interval, and re-fetched when a
    presented ``kid`` is unknown, which is how a rotated signing key is picked up
    without a restart. A failed fetch never discards keys that already verified.
    """

    _MIN_REFRESH_SECONDS = 10

    def __init__(self, loader, cache_seconds=300, clock=time.time):
        self._loader = loader
        self._cache_seconds = cache_seconds
        self._clock = clock
        self._keys = {}
        self._fetched_at = 0.0
        self._last_error = None
        self._lock = threading.Lock()

    def get(self, kid):
        with self._lock:
            now = self._clock()
            if not self._keys or now - self._fetched_at >= self._cache_seconds:
                self._refresh()
            key = self._select(kid)
            if key is None and now - self._fetched_at >= self._MIN_REFRESH_SECONDS:
                # The kid may belong to a key rotated in since the last fetch.
                self._refresh()
                key = self._select(kid)
            return key

    @property
    def last_error(self):
        """Return an actionable loader failure, or None after a healthy refresh."""
        with self._lock:
            return self._last_error

    def _select(self, kid):
        if kid is not None:
            return self._keys.get(kid)
        # A token without a kid is only resolvable when the set is unambiguous.
        if len(self._keys) == 1:
            return next(iter(self._keys.values()))
        return None

    def _refresh(self):
        try:
            document = self._loader()
        except Exception:
            # Record the attempt so a persistent failure does not busy-loop.
            self._last_error = self._jwks_error()
            self._fetched_at = self._clock()
            return
        if not isinstance(document, dict) or not isinstance(document.get("keys"), list):
            self._last_error = self._jwks_error()
            self._fetched_at = self._clock()
            return
        keys = {}
        for jwk in document["keys"]:
            if not isinstance(jwk, dict):
                continue
            if jwk.get("kty") != "RSA":
                continue
            try:
                keys[jwk.get("kid")] = _jwk_to_rsa_public(jwk)
            except (KeyError, ValueError, TypeError, UnicodeError):
                continue
        if keys:
            self._keys = keys
            self._last_error = None
        else:
            self._last_error = self._jwks_error()
        self._fetched_at = self._clock()

    @staticmethod
    def _jwks_error():
        return (
            "authentication key set could not be loaded or parsed. Next: ask the operator "
            "to verify the configured JWKS path or URL, publish at least one usable RS256 "
            "key, then retry"
        )


def _file_jwks_loader(path):
    def load():
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)

    return load


def _url_jwks_loader(url, timeout=10):
    def load():
        with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310
            return json.loads(response.read().decode("utf-8"))

    return load


class OAuth2Verifier:
    """Verify a bearer JWT under a single pinned algorithm (HS256 or RS256)."""

    def __init__(self, algorithm="HS256", secret=None, key_store=None,
                 issuer=None, audience=None, client_id_claim="sub",
                 roles_claim="roles", leeway_seconds=30, clock=time.time):
        self._algorithm = algorithm
        self._secret = secret
        self._key_store = key_store
        self._issuer = issuer
        self._audience = audience
        self._client_id_claim = client_id_claim
        self._roles_claim = roles_claim
        self._leeway = leeway_seconds
        self._clock = clock

    def verify(self, token):
        try:
            parts = token.split(".")
        except (AttributeError, TypeError):
            return None, "malformed token"
        if len(parts) != 3:
            return None, "malformed token"
        header_segment, payload_segment, signature_segment = parts
        try:
            header = json.loads(_b64url_decode(header_segment))
            payload = json.loads(_b64url_decode(payload_segment))
            signature = _b64url_decode(signature_segment)
        except (TypeError, ValueError, UnicodeError, json.JSONDecodeError):
            return None, "malformed token"
        if not isinstance(header, dict) or not isinstance(payload, dict):
            return None, "malformed token"

        # Pin the algorithm. This rejects the alg=none downgrade and the
        # confusion attack where an RS256 verifier is handed an HS256 token
        # signed with the public key treated as a shared secret.
        if header.get("alg") != self._algorithm:
            return None, "unsupported token algorithm"

        try:
            signing_input = (header_segment + "." + payload_segment).encode("ascii")
        except UnicodeEncodeError:
            return None, "malformed token"
        signature_ok, signature_error = self._signature_status(
            header, signing_input, signature
        )
        if not signature_ok:
            return None, signature_error or "bad token signature"

        now = self._clock()
        exp = payload.get("exp")
        if exp is not None:
            exp_value = _numeric_date(exp)
            if exp_value is None:
                return None, "token has an invalid 'exp' claim"
            if now > exp_value + self._leeway:
                return None, "token expired"
        nbf = payload.get("nbf")
        if nbf is not None:
            nbf_value = _numeric_date(nbf)
            if nbf_value is None:
                return None, "token has an invalid 'nbf' claim"
            if now < nbf_value - self._leeway:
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

    def _signature_status(self, header, signing_input, signature):
        if self._algorithm == "HS256":
            expected = hmac.new(
                self._secret.encode("utf-8"), signing_input, hashlib.sha256
            ).digest()
            return hmac.compare_digest(expected, signature), None
        # RS256: resolve the public key by kid from the JWKS store.
        key = self._key_store.get(header.get("kid"))
        if key is None:
            return False, self._key_store.last_error
        modulus, exponent = key
        return (
            rsa_pkcs1_v15_sha256_verify(modulus, exponent, signature, signing_input),
            None,
        )


def _audience_matches(claim, expected):
    if claim is None:
        return False
    if isinstance(claim, list):
        return expected in claim
    return claim == expected


def _numeric_date(value):
    """Parse a JWT NumericDate without accepting booleans, NaN, or infinity."""
    if isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if math.isfinite(parsed) else None


def build_jwks_key_store(cfg, clock=time.time):
    """Build a :class:`JwksKeyStore` from a local file or an issuer endpoint."""
    if cfg.jwks_path:
        loader = _file_jwks_loader(cfg.jwks_path)
    else:
        loader = _url_jwks_loader(cfg.jwks_url)
    return JwksKeyStore(loader, cache_seconds=cfg.jwks_cache_seconds, clock=clock)


def build_authenticator(auth_config):
    """Build an :class:`Authenticator` from a parsed ``AuthConfig``.

    For HS256 the signing secret is read from the environment variable named in
    the config, so the secret itself never lives in the configuration file. For
    RS256 the public keys come from a JWKS file or endpoint and no secret is
    needed at all.
    """
    oauth2 = None
    cfg = auth_config.oauth2
    if cfg is not None and cfg.enabled:
        common = dict(
            issuer=cfg.issuer,
            audience=cfg.audience,
            client_id_claim=cfg.client_id_claim,
            roles_claim=cfg.roles_claim,
            leeway_seconds=cfg.leeway_seconds,
        )
        if cfg.algorithm == "RS256":
            oauth2 = OAuth2Verifier(
                algorithm="RS256", key_store=build_jwks_key_store(cfg), **common
            )
        else:
            secret = os.environ.get(cfg.hs256_secret_env)
            if not secret:
                raise ConfigError(
                    f"oauth2 is enabled but environment variable "
                    f"'{cfg.hs256_secret_env}' is empty"
                )
            oauth2 = OAuth2Verifier(algorithm="HS256", secret=secret, **common)
    return Authenticator(api_keys=auth_config.api_keys, oauth2=oauth2)
