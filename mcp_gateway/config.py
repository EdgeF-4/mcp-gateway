"""Load and validate the gateway configuration.

The configuration is a single JSON document. It is loaded once at startup into a
tree of frozen dataclasses so the rest of the code works with typed objects
rather than raw dictionaries. Unknown sections and fields are rejected. A typo
in a security control must fail closed instead of silently disabling
authentication, policy, or auditing. Other shape errors also fail fast with a
clear ``ConfigError`` instead of surfacing as a confusing runtime fault later.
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
    max_body_bytes: int = 1048576
    allowed_origins: tuple = ()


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
    jwks_path: str = None
    jwks_url: str = None
    jwks_cache_seconds: int = 300
    client_id_claim: str = "sub"
    roles_claim: str = "roles"
    leeway_seconds: int = 30


@dataclass(frozen=True)
class AuthConfig:
    enabled: bool = False
    api_keys: tuple = ()
    oauth2: OAuth2Config = None


@dataclass(frozen=True)
class PolicyRule:
    client_id: str = None
    roles: tuple = ()
    allow: tuple = ()
    deny: tuple = ()


@dataclass(frozen=True)
class PolicyConfig:
    default: str = "deny"
    rules: tuple = ()


@dataclass(frozen=True)
class RateLimitRule:
    per_minute: int
    burst: int


@dataclass(frozen=True)
class RateLimitConfig:
    enabled: bool = True
    default: RateLimitRule = None
    per_client: dict = field(default_factory=dict)
    per_tool: dict = field(default_factory=dict)
    quotas: dict = field(default_factory=dict)


@dataclass(frozen=True)
class AuditConfig:
    enabled: bool = False
    database_path: str = "data/audit.db"
    redact: bool = True
    admin_roles: tuple = ("admin",)


@dataclass(frozen=True)
class Config:
    server: ServerConfig
    routing: RoutingConfig
    upstreams: tuple
    raw: dict = field(default_factory=dict)
    auth: AuthConfig = None
    policy: PolicyConfig = None
    rate_limits: RateLimitConfig = None
    audit: AuditConfig = None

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


def _reject_unknown(d, allowed, where):
    unknown = sorted(set(d) - set(allowed))
    if unknown:
        fields = ", ".join(repr(field) for field in unknown)
        raise ConfigError(f"{where}: unknown field(s): {fields}")


def _parse_server(d):
    d = _as_dict(d, "server")
    _reject_unknown(
        d,
        {"host", "port", "request_timeout_seconds", "max_body_bytes", "allowed_origins"},
        "server",
    )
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
    try:
        max_body = int(d.get("max_body_bytes", 1048576))
    except (TypeError, ValueError):
        raise ConfigError("server.max_body_bytes must be an integer")
    if max_body <= 0:
        raise ConfigError("server.max_body_bytes must be positive")
    allowed_origins = d.get("allowed_origins", [])
    if not isinstance(allowed_origins, list):
        raise ConfigError("server.allowed_origins must be a list")
    return ServerConfig(
        host=str(d.get("host", "127.0.0.1")),
        port=port,
        request_timeout_seconds=timeout,
        max_body_bytes=max_body,
        allowed_origins=tuple(str(origin) for origin in allowed_origins),
    )


def _parse_routing(d):
    d = _as_dict(d, "routing")
    _reject_unknown(d, {"namespace_separator"}, "routing")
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
        _reject_unknown(
            item,
            {"name", "transport", "command", "args", "env", "cwd", "enabled"},
            where,
        )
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
    _reject_unknown(
        d,
        {
            "enabled",
            "issuer",
            "audience",
            "algorithm",
            "hs256_secret_env",
            "jwks_path",
            "jwks_url",
            "jwks_cache_seconds",
            "client_id_claim",
            "roles_claim",
            "leeway_seconds",
        },
        "auth.oauth2",
    )
    try:
        leeway = int(d.get("leeway_seconds", 30))
    except (TypeError, ValueError):
        raise ConfigError("auth.oauth2.leeway_seconds must be an integer")
    algorithm = str(d.get("algorithm", "HS256")).upper()
    if algorithm not in ("HS256", "RS256"):
        raise ConfigError(
            f"auth.oauth2.algorithm '{algorithm}' is not supported (HS256 or RS256)"
        )
    enabled = bool(d.get("enabled", False))
    secret_env = d.get("hs256_secret_env")
    jwks_path = _opt_str(d.get("jwks_path"))
    jwks_url = _opt_str(d.get("jwks_url"))
    if enabled and algorithm == "HS256" and not secret_env:
        raise ConfigError("auth.oauth2 uses HS256 but hs256_secret_env is not set")
    if enabled and algorithm == "RS256" and not (jwks_path or jwks_url):
        raise ConfigError(
            "auth.oauth2 uses RS256 but neither jwks_path nor jwks_url is set"
        )
    if jwks_url is not None:
        scheme = jwks_url.split("://", 1)[0].lower() if "://" in jwks_url else ""
        if scheme not in ("http", "https"):
            raise ConfigError("auth.oauth2.jwks_url must be an http(s) URL")
    try:
        cache_seconds = int(d.get("jwks_cache_seconds", 300))
    except (TypeError, ValueError):
        raise ConfigError("auth.oauth2.jwks_cache_seconds must be an integer")
    if cache_seconds < 0:
        raise ConfigError("auth.oauth2.jwks_cache_seconds must not be negative")
    return OAuth2Config(
        enabled=enabled,
        issuer=_opt_str(d.get("issuer")),
        audience=_opt_str(d.get("audience")),
        algorithm=algorithm,
        hs256_secret_env=_opt_str(secret_env),
        jwks_path=jwks_path,
        jwks_url=jwks_url,
        jwks_cache_seconds=cache_seconds,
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
        _reject_unknown(item, {"client_id", "key_sha256", "roles"}, where)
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
    _reject_unknown(d, {"enabled", "api_keys", "oauth2"}, "auth")
    return AuthConfig(
        enabled=bool(d.get("enabled", False)),
        api_keys=_parse_api_keys(d.get("api_keys")),
        oauth2=_parse_oauth2(d.get("oauth2")),
    )


def _opt_str(value):
    return None if value is None else str(value)


def _str_list(value, where):
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ConfigError(f"{where}: expected a list")
    return tuple(str(v) for v in value)


def _parse_policy(d):
    if d is None:
        return None
    d = _as_dict(d, "policy")
    _reject_unknown(d, {"default", "rules"}, "policy")
    default = str(d.get("default", "deny")).lower()
    if default not in ("allow", "deny"):
        raise ConfigError("policy.default must be 'allow' or 'deny'")
    raw_rules = d.get("rules", [])
    if not isinstance(raw_rules, list):
        raise ConfigError("policy.rules must be a list")
    rules = []
    for index, item in enumerate(raw_rules):
        where = f"policy.rules[{index}]"
        if not isinstance(item, dict):
            raise ConfigError(f"{where}: expected an object")
        _reject_unknown(item, {"client_id", "roles", "allow", "deny"}, where)
        rules.append(
            PolicyRule(
                client_id=_opt_str(item.get("client_id")),
                roles=_str_list(item.get("roles"), f"{where}.roles"),
                allow=_str_list(item.get("allow"), f"{where}.allow"),
                deny=_str_list(item.get("deny"), f"{where}.deny"),
            )
        )
    return PolicyConfig(default=default, rules=tuple(rules))


def _parse_rate_rule(d, where):
    d = _as_dict(d, where)
    _reject_unknown(d, {"per_minute", "burst"}, where)
    try:
        per_minute = int(d["per_minute"])
    except (KeyError, TypeError, ValueError):
        raise ConfigError(f"{where}: per_minute must be an integer")
    if per_minute <= 0:
        raise ConfigError(f"{where}: per_minute must be positive")
    burst = d.get("burst", per_minute)
    try:
        burst = int(burst)
    except (TypeError, ValueError):
        raise ConfigError(f"{where}: burst must be an integer")
    if burst < 1:
        raise ConfigError(f"{where}: burst must be at least 1")
    return RateLimitRule(per_minute=per_minute, burst=burst)


def _parse_rate_limits(d):
    if d is None:
        return None
    d = _as_dict(d, "rate_limits")
    _reject_unknown(
        d, {"enabled", "default", "per_client", "per_tool", "quotas"}, "rate_limits"
    )
    default_raw = d.get("default", {"per_minute": 60, "burst": 10})
    default = _parse_rate_rule(default_raw, "rate_limits.default")

    per_client = {}
    for client_id, rule in _as_dict(d.get("per_client"), "rate_limits.per_client").items():
        per_client[str(client_id)] = _parse_rate_rule(
            rule, f"rate_limits.per_client.{client_id}"
        )

    per_tool = {}
    for tool, rule in _as_dict(d.get("per_tool"), "rate_limits.per_tool").items():
        per_tool[str(tool)] = _parse_rate_rule(rule, f"rate_limits.per_tool.{tool}")

    quotas = {}
    for client_id, quota in _as_dict(d.get("quotas"), "rate_limits.quotas").items():
        quota = _as_dict(quota, f"rate_limits.quotas.{client_id}")
        _reject_unknown(quota, {"per_day"}, f"rate_limits.quotas.{client_id}")
        if "per_day" in quota:
            try:
                per_day = int(quota["per_day"])
            except (TypeError, ValueError):
                raise ConfigError(f"rate_limits.quotas.{client_id}.per_day must be an integer")
            if per_day < 0:
                raise ConfigError(f"rate_limits.quotas.{client_id}.per_day must not be negative")
            quotas[str(client_id)] = {"per_day": per_day}

    return RateLimitConfig(
        enabled=bool(d.get("enabled", True)),
        default=default,
        per_client=per_client,
        per_tool=per_tool,
        quotas=quotas,
    )


def _parse_audit(d):
    if d is None:
        return None
    d = _as_dict(d, "audit")
    _reject_unknown(d, {"enabled", "database_path", "redact", "admin_roles"}, "audit")
    roles = d.get("admin_roles", ["admin"])
    if not isinstance(roles, list):
        raise ConfigError("audit.admin_roles must be a list")
    return AuditConfig(
        enabled=bool(d.get("enabled", False)),
        database_path=str(d.get("database_path", "data/audit.db")),
        redact=bool(d.get("redact", True)),
        admin_roles=tuple(str(r) for r in roles),
    )


def from_dict(raw):
    """Build a :class:`Config` from an already-parsed JSON document."""
    if not isinstance(raw, dict):
        raise ConfigError("configuration root must be a JSON object")
    _reject_unknown(
        raw,
        {"server", "routing", "upstreams", "auth", "policy", "rate_limits", "audit"},
        "configuration",
    )
    return Config(
        server=_parse_server(raw.get("server")),
        routing=_parse_routing(raw.get("routing")),
        upstreams=_parse_upstreams(raw.get("upstreams")),
        auth=_parse_auth(raw.get("auth")),
        policy=_parse_policy(raw.get("policy")),
        rate_limits=_parse_rate_limits(raw.get("rate_limits")),
        audit=_parse_audit(raw.get("audit")),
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
