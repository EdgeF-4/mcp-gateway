# MCP Gateway

A self-hostable, MCP-aware control plane for `tools/list` and `tools/call`. It
sits in front of Model Context Protocol (MCP) stdio servers and adds
authentication, per-tool policy, rate limiting and quotas, and a redacted audit
trail of authenticated tool calls.

![License: MIT](https://img.shields.io/badge/license-MIT-blue)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Runtime dependencies: none](https://img.shields.io/badge/runtime%20dependencies-none-brightgreen)

> **Protocol compatibility:** Version 0.1.0 implements the initialization-era
> `2024-11-05` method set. Upstreams use the standard stdio transport. Clients
> use this project's documented, synchronous JSON-RPC-over-HTTP transport, not
> the standard 2024 HTTP+SSE transport or newer Streamable HTTP transport. It is
> therefore not yet a drop-in endpoint for current MCP SDK clients.

## The problem

The Model Context Protocol is the open standard for connecting applications to
external tools and data. An MCP server exposes a set of tools; a client calls
them. That model is clean, but each server is on its own for everything around
the call. There is no shared notion of who the caller is, no common place to say
"this client may read but not write", no rate limit to stop one client
exhausting a backend, and no record of what was called with what arguments.

In practice that means exposing an MCP server directly to more than one client
forces you to rebuild the same controls inside every server, or to go without
them. Neither is a good answer once real clients and real data are involved.

## What this is

MCP Gateway is a single process that accepts its documented JSON-RPC HTTP calls
on one side and speaks MCP over stdio to one or more upstream servers on the
other. In between it runs a short, explicit pipeline:

```
client  ->  authenticate  ->  policy  ->  rate limit  ->  route  ->  upstream
                                                              |
                                                          audit (redacted)
```

It presents a single, unified tool catalog drawn from every upstream, namespaced
so two servers can both expose a tool called `read` without colliding. A client
only sees, and can only call, the tools its identity is permitted to use.

## Why a gateway beats exposing MCP servers raw

- One front door. Clients authenticate once, to the gateway, instead of every
  server inventing its own scheme.
- Identity that travels. Each request is attributed to a client identity that
  policy, limits, and the audit log all share.
- Policy outside the server. Allow and deny rules live in the gateway, so you
  can restrict a tool without modifying or trusting the server that provides it.
- A real audit trail. Every authenticated tool call, including policy-denied and
  rate-limited attempts, is recorded to a queryable store with secrets stripped
  out. Requests rejected during authentication are not recorded.
- Blast-radius control. Per-client and per-tool rate limits and daily quotas
  stop one caller, or one runaway loop, from overwhelming a backend.
- Defense in depth for secrets. Secret-looking values are redacted before they
  reach the log or a client-facing error.

## How it compares to the alternatives

There are two other ways to put controls in front of MCP, and both fall short
for the same reason: the controls and the protocol live in different places.

| Capability | Controls in each server | Generic API gateway | MCP Gateway |
| --- | --- | --- | --- |
| Understands MCP (`tools/list`, `tools/call`) | Yes, per server | Usually needs a custom body-inspection plugin | Yes |
| One unified, namespaced tool catalog | No | No | Yes |
| Allow and deny by individual tool | Reimplemented per server | Route and method only | Yes |
| One identity shared by policy, limits, and audit | No, per server | Partial | Yes |
| Tool arguments redacted in logs and errors | Do it yourself | No | Yes |
| Audit trail of authenticated tool calls, including denied ones | Do it yourself | Access logs, not tool-aware | Yes |
| Rate limits per client and per tool | Do it yourself | Per route, not per tool | Yes |
| Operational cost | Every server reimplements it | Another service to run and tune | One process, zero dependencies |

A generic API gateway like nginx, Kong, or Envoy can terminate TLS and rate-limit
a path. Distinguishing `tools/call name=delete_repository` from
`tools/call name=read_file` on the same `POST /mcp` path normally requires a
custom body-inspection plugin and MCP-specific policy.

Building the controls into each server makes every server reimplement
authentication, per-tool policy, rate limiting, audit, and redaction, and trust
each one to get all of it right. MCP Gateway does it once, in front, so a new
stdio upstream inherits the whole control plane without writing any of it.

## Features

- API key authentication (keys stored only as SHA-256 digests) and OAuth2 bearer
  tokens. JWTs are verified locally as HS256 (shared secret) or RS256 (public key
  from a JWKS file or issuer endpoint, selected by `kid`), with the algorithm
  pinned and expiry, not-before, issuer, and audience all checked.
- Per-client and per-role policy with allow and deny glob patterns over tool
  names. Deny takes precedence, and the catalog a client sees matches its policy.
- Token-bucket rate limiting per client and per tool, plus rolling daily quotas.
- Audit logging to SQLite: who, which server and tool, redacted arguments,
  status, latency. Queryable over an admin-only HTTP endpoint.
- Redaction of secret-looking values in logs and errors.
- Multi-server routing with a single namespaced tool catalog.
- Zero runtime dependencies. The whole gateway is built on the Python standard
  library, so it is small, easy to audit, and trivial to self-host.

## Quickstart

Requires Python 3.10 or newer. There is nothing to install.

```bash
git clone https://github.com/EdgeF-4/mcp-gateway.git
cd mcp-gateway

# Create your local config from the example and lock it down.
cp config.example.json config.json
chmod 600 config.json

# Validate it, then run.
python3 -m mcp_gateway --config config.json --check-config
python3 -m mcp_gateway --config config.json
```

The example config proxies a bundled stub MCP server so you can try the gateway
end to end with no other moving parts. The example defines two API keys whose
raw values are `example-key-for-alice` and `example-key-for-ops`. Replace them
before exposing the gateway anywhere (see `scripts/hash_key.py` below).

In another terminal:

```bash
# List the tools the "alice" identity is allowed to see.
curl -s http://127.0.0.1:8080/mcp \
  -H 'X-API-Key: example-key-for-alice' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

# Call one of them.
curl -s http://127.0.0.1:8080/mcp \
  -H 'X-API-Key: example-key-for-alice' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call",
       "params":{"name":"demo__echo","arguments":{"text":"hello"}}}'

# Read the audit trail (the "ops" identity has the admin role).
curl -s http://127.0.0.1:8080/audit -H 'X-API-Key: example-key-for-ops'
```

### Generate your own API keys

The gateway never stores raw keys. Generate a strong key and put its digest in
the config:

```bash
python3 scripts/hash_key.py --generate
# key:    <hand this to the client>
# sha256: <put this in config.json under auth.api_keys[].key_sha256>
```

### Run with Docker

```bash
cp config.example.json config.json
# For container networking, set "host": "0.0.0.0" in config.json.
docker compose up --build
```

The compose file mounts `config.json` read-only and persists the audit database
in a named volume. Its published port binds to host loopback by default. Put a
TLS-terminating reverse proxy in front before allowing remote access. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the container layout.

## Configuration reference

Configuration is a single JSON file. It holds credentials and per-deployment
settings, so it is gitignored and should be `chmod 600`. The signing secret for
OAuth2 is never stored in the file; it is read from an environment variable named
in the config. Start from `config.example.json`. Unknown sections and fields are
rejected so a typo cannot silently disable a security control.

### `server`

| Field | Default | Meaning |
| --- | --- | --- |
| `host` | `127.0.0.1` | Address to bind. Use `0.0.0.0` inside a container. |
| `port` | `8080` | Port to listen on. |
| `request_timeout_seconds` | `30` | How long to wait for an upstream response. |
| `max_body_bytes` | `1048576` | Largest accepted request body. A larger request is refused with `413` before it is read. |
| `allowed_origins` | `[]` | Exact browser `Origin` values allowed to call the server. Unlisted origins are refused to prevent DNS rebinding. Non-browser clients normally omit `Origin`. |

### `routing`

| Field | Default | Meaning |
| --- | --- | --- |
| `namespace_separator` | `__` | Joins server name and tool name in the catalog, for example `demo__echo`. |

### `upstreams`

A list of MCP servers to proxy. Each is launched as a child process and spoken
to over stdio.

| Field | Default | Meaning |
| --- | --- | --- |
| `name` | required | Unique name. Becomes the namespace prefix for the server's tools. |
| `transport` | `stdio` | Only `stdio` is supported today. |
| `command` | required | Executable to launch. |
| `args` | `[]` | Arguments passed to the command. |
| `env` | `{}` | Extra environment variables for the child process. |
| `cwd` | `null` | Working directory for the child process. |
| `enabled` | `true` | Set `false` to keep an entry without loading it. |

### `auth`

| Field | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | Turn authentication on. When off, all requests share one public identity. |
| `api_keys` | `[]` | List of `{client_id, key_sha256, roles}`. Keys are matched by SHA-256 digest. |
| `oauth2` | `null` | OAuth2 bearer settings (below). |

`auth.oauth2`:

| Field | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | Accept OAuth2 bearer tokens. |
| `issuer` | `null` | If set, the token `iss` claim must match. |
| `audience` | `null` | If set, the token `aud` claim must match. |
| `algorithm` | `HS256` | Signing algorithm to accept: `HS256` or `RS256`. The token header `alg` must match it. |
| `hs256_secret_env` | required for HS256 | Name of the environment variable holding the shared signing secret. |
| `jwks_path` | `null` | For RS256: path to a local JWKS file with the issuer's public keys. |
| `jwks_url` | `null` | For RS256: an `http(s)` JWKS endpoint to fetch public keys from. |
| `jwks_cache_seconds` | `300` | How long fetched JWKS keys are cached. An unknown `kid` forces an early refresh so rotated keys are picked up. |
| `client_id_claim` | `sub` | Claim used as the client identity. |
| `roles_claim` | `roles` | Claim used for roles. |
| `leeway_seconds` | `30` | Clock skew allowance for expiry checks. |

For RS256, set `algorithm` to `RS256` and point either `jwks_path` or `jwks_url`
at the issuer's key set. The gateway selects the verification key by the token's
`kid`, verifies the RSA signature locally, and never needs a shared secret.

Clients present either header form:

```
X-API-Key: <raw key>
Authorization: Bearer <raw key or JWT>
```

### `policy`

| Field | Default | Meaning |
| --- | --- | --- |
| `default` | `deny` | Stance when no rule matches: `allow` or `deny`. |
| `rules` | `[]` | Ordered list of rules (below). |

Each rule targets a subject and lists patterns matched against the namespaced
tool name:

| Field | Meaning |
| --- | --- |
| `client_id` | Target a specific client. Use `*` for everyone. Omit to make the rule global. |
| `roles` | Target any client holding one of these roles. |
| `allow` | Glob patterns that permit a tool, for example `demo__read_*`. |
| `deny` | Glob patterns that forbid a tool. Deny always wins. |

### `rate_limits`

| Field | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Turn limiting on. |
| `default` | `{per_minute, burst}` | Limit applied to any client without an override. |
| `per_client` | `{}` | Map of `client_id` to `{per_minute, burst}`. |
| `per_tool` | `{}` | Map of namespaced tool name to `{per_minute, burst}`. |
| `quotas` | `{}` | Map of `client_id` to `{per_day}`, a rolling daily cap. |

`per_minute` sets the refill rate and `burst` the bucket size. A call must
satisfy the client bucket, the tool bucket when one applies, and the daily
quota; nothing is consumed unless all of them have room.

### `audit`

| Field | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | Turn audit logging on. |
| `database_path` | `data/audit.db` | SQLite file. Its directory is created if missing. |
| `redact` | `true` | Redact secret-looking values before storing or returning them. |
| `admin_roles` | `["admin"]` | Roles allowed to read `GET /audit`. |

`GET /audit` accepts `client`, `server`, `tool`, `status`, `since`, `until`
(epoch seconds), and `limit` query parameters.

## HTTP endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/mcp` | Project-specific synchronous JSON-RPC endpoint for the supported MCP methods. Accepts a single message or a batch. |
| `GET` | `/healthz` | Liveness check. |
| `GET` | `/audit` | Query the audit trail. Requires an admin role. |

## Security model

The gateway is a trust boundary. Clients are untrusted until authenticated;
upstream servers are trusted to do what their tools say but are never shown a
client's raw credentials. Gateway API keys are stored as digests and the signing
secret comes from the environment. The configuration is still sensitive because
operators may place upstream environment values in it. Audit data is redacted
before write by default. The full analysis, including residual risks and
non-goals, is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Testing

The suite starts a real gateway, a real HTTP server on an ephemeral port, and a
real stub upstream as a child process, so tests exercise the same path a
deployed request takes.

```bash
python3 -m unittest discover -s tests -t .
```

## Project layout

```
mcp_gateway/
  config.py      configuration loading and validation
  jsonrpc.py     JSON-RPC 2.0 helpers
  upstream.py    stdio MCP client with response demultiplexing
  stub_server.py a bundled MCP server for tests and the quickstart
  gateway.py     routing, the unified catalog, and the call pipeline
  auth.py        API key and OAuth2 bearer authentication
  policy.py      per-client and per-tool allow and deny rules
  ratelimit.py   token-bucket rate limiting and daily quotas
  redaction.py   masking of secret-looking values
  audit.py       SQLite audit store and query
  server.py      the HTTP front door
  app.py         wires configuration into a ready gateway
docs/            architecture and threat model
scripts/         key hashing and publishing helpers
tests/           the test suite
```

## Limitations and roadmap

This is a focused implementation, and it is honest about its edges:

- The incoming HTTP endpoint is a project-specific synchronous transport for the
  `2024-11-05` method set. It does not implement the standard 2024 HTTP+SSE
  transport, 2025+ Streamable HTTP, or the current per-request protocol-version
  negotiation and discovery flow. Standard current MCP clients will need a
  compatible adapter. This is the main interoperability gap.
- Upstreams are spoken to over stdio. An HTTP upstream transport is a natural
  next step; the `upstream` module is structured to accept one.
- OAuth2 verification covers HS256 and RS256, which together fit shared-secret
  and JWKS-based identity providers. Elliptic-curve algorithms (ES256, EdDSA)
  are not implemented; an RS256 issuer is the supported asymmetric path.
- Rate-limit and quota state is in memory, which is correct for a single
  instance. Running several instances behind a load balancer would want a shared
  store.

## License

MIT. See [LICENSE](LICENSE).
