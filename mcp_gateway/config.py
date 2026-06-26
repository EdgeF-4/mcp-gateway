"""Load and validate the gateway configuration.

The configuration is a single JSON document. It is loaded once at startup into a
tree of frozen dataclasses so the rest of the code works with typed objects
rather than raw dictionaries. Unknown sections are ignored rather than rejected
so a newer config can still be read by an older build.

The loader is deliberately strict about the shape of the sections it does
understand: a malformed upstream or a non-integer port fails fast with a clear
``ConfigError`` instead of surfacing as a confusing runtime fault later.
"""

import json
import os
from dataclasses import dataclass, field

from .errors import ConfigError


@dataclass(frozen=True)
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 8080
    request_timeout_seconds: float = 30.0


@dataclass(frozen=True)
class RoutingConfig:
    namespace_separator: str = "__"


@dataclass(frozen=True)
class UpstreamConfig:
    name: str
    transport: str
    command: str
    args: tuple = ()
    env: dict = field(default_factory=dict)
    cwd: str = None
    enabled: bool = True


@dataclass(frozen=True)
class ApiKeyRecord:
    client_id: str
    key_sha256: str
    roles: tuple = ()


@dataclass(frozen=True)
class OAuth2Config:
    enabled: bool = False
    issuer: str = None
    audience: str = None
    algorithm: str = "HS256"
    hs256_secret_env: str = None
    client_id_claim: str = "sub"
    roles_claim: str = "roles"
    leeway_seconds: int = 30


@dataclass(frozen=True)
class AuthConfig:
    enabled: bool = False
    api_keys: tuple = ()
    oauth2: OAuth2Config = None


@dataclass(frozen=True)
class Config:
    server: ServerConfig
    routing: RoutingConfig
    upstreams: tuple
    raw: dict = field(default_factory=dict)
    auth: AuthConfig = None

    @property
    def enabled_upstreams(self):
        return tuple(u for u in self.upstreams if u.enabled)


def _require(d, key, where):
    if key not in d:
        raise ConfigError(f"{where}: missing required field '{key}'")
    return d[key]


def _as_dict(value, where):
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: expected an object")
    return value


def _parse_server(d):
    d = _as_dict(d, "server")
    try:
        port = int(d.get("port", 8080))
    except (TypeError, ValueError):
        raise ConfigError("server.port must be an integer")
    if not (0 <= port <= 65535):
        raise ConfigError("server.port must be between 0 and 65535")
    try:
        timeout = float(d.get("request_timeout_seconds", 30.0))
    except (TypeError, ValueError):
        raise ConfigError("server.request_timeout_seconds must be a number")
    if timeout <= 0:
        raise ConfigError("server.request_timeout_seconds must be positive")
    return ServerConfig(
        host=str(d.get("host", "127.0.0.1")),
        port=port,
        request_timeout_seconds=timeout,
    )


def _parse_routing(d):
    d = _as_dict(d, "routing")
    sep = str(d.get("namespace_separator", "__"))
    if not sep:
        raise ConfigError("routing.namespace_separator must not be empty")
    return RoutingConfig(namespace_separator=sep)


def _parse_upstreams(items):
    if items is None:
        items = []
    if not isinstance(items, list):
        raise ConfigError("upstreams must be a list")
    parsed = []
    seen = set()
    for index, item in enumerate(items):
        where = f"upstreams[{index}]"
        if not isinstance(item, dict):
            raise ConfigError(f"{where}: expected an object")
        name = str(_require(item, "name", where))
        if name in seen:
            raise ConfigError(f"{where}: duplicate upstream name '{name}'")
        seen.add(name)
        transport = str(item.get("transport", "stdio"))
        if transport != "stdio":
            raise ConfigError(
                f"{where}: unsupported transport '{transport}' (only 'stdio' is supported)"
            )
        command = str(_require(item, "command", where))
        args = item.get("args", [])
        if not isinstance(args, list):
            raise ConfigError(f"{where}: 'args' must be a list")
        env = _as_dict(item.get("env"), f"{where}.env")
        cwd = item.get("cwd")
        if cwd is not None:
            cwd = str(cwd)
        parsed.append(
            UpstreamConfig(
                name=name,
                transport=transport,
                command=command,
                args=tuple(str(a) for a in args),
                env={str(k): str(v) for k, v in env.items()},
                cwd=cwd,
                enabled=bool(item.get("enabled", True)),
            )
        )
    return tuple(parsed)


def _parse_oauth2(d):
    d = _as_dict(d, "auth.oauth2")
    if not d:
        return None
    try:
        leeway = int(d.get("leeway_seconds", 30))
    except (TypeError, ValueError):
        raise ConfigError("auth.oauth2.leeway_seconds must be an integer")
    algorithm = str(d.get("algorithm", "HS256")).upper()
    if algorithm != "HS256":
        raise ConfigError(
            f"auth.oauth2.algorithm '{algorithm}' is not supported (only HS256)"
        )
    enabled = bool(d.get("enabled", False))
    secret_env = d.get("hs256_secret_env")
    if enabled and not secret_env:
        raise ConfigError("auth.oauth2 is enabled but hs256_secret_env is not set")
    return OAuth2Config(
        enabled=enabled,
        issuer=_opt_str(d.get("issuer")),
        audience=_opt_str(d.get("audience")),
        algorithm=algorithm,
        hs256_secret_env=_opt_str(secret_env),
        client_id_claim=str(d.get("client_id_claim", "sub")),
        roles_claim=str(d.get("roles_claim", "roles")),
        leeway_seconds=leeway,
    )


def _parse_api_keys(items):
    if items is None:
        items = []
    if not isinstance(items, list):
        raise ConfigError("auth.api_keys must be a list")
    records = []
    for index, item in enumerate(items):
        where = f"auth.api_keys[{index}]"
        if not isinstance(item, dict):
            raise ConfigError(f"{where}: expected an object")
        client_id = str(_require(item, "client_id", where))
        key_sha256 = str(_require(item, "key_sha256", where)).lower()
        if len(key_sha256) != 64 or any(c not in "0123456789abcdef" for c in key_sha256):
            raise ConfigError(f"{where}: key_sha256 must be a 64 character hex digest")
        roles = item.get("roles", [])
        if not isinstance(roles, list):
            raise ConfigError(f"{where}: roles must be a list")
        records.append(
            ApiKeyRecord(
                client_id=client_id,
                key_sha256=key_sha256,
                roles=tuple(str(r) for r in roles),
            )
        )
    return tuple(records)


def _parse_auth(d):
    if d is None:
        return None
    d = _as_dict(d, "auth")
    return AuthConfig(
        enabled=bool(d.get("enabled", False)),
        api_keys=_parse_api_keys(d.get("api_keys")),
        oauth2=_parse_oauth2(d.get("oauth2")),
    )


def _opt_str(value):
    return None if value is None else str(value)


def from_dict(raw):
    """Build a :class:`Config` from an already-parsed JSON document."""
    if not isinstance(raw, dict):
        raise ConfigError("configuration root must be a JSON object")
    return Config(
        server=_parse_server(raw.get("server")),
        routing=_parse_routing(raw.get("routing")),
        upstreams=_parse_upstreams(raw.get("upstreams")),
        auth=_parse_auth(raw.get("auth")),
        raw=raw,
    )


def load_config(path):
    """Read, parse, and validate the configuration file at ``path``."""
    if not os.path.exists(path):
        raise ConfigError(f"configuration file not found: {path}")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ConfigError(f"could not read configuration {path}: {exc}")
    return from_dict(raw)
