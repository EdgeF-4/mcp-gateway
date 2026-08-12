# MCP Gateway: legacy policy proxy

MCP Gateway gives platform teams with legacy JSON-RPC callers one self-hosted
control point for authenticating, authorizing, limiting, and auditing calls to
several MCP stdio servers. It exists so those teams do not rebuild the same
controls in every server, but it is not a current standard MCP gateway and
current SDKs cannot connect to it directly.

![License: MIT](https://img.shields.io/badge/license-MIT-blue)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Runtime dependencies: none](https://img.shields.io/badge/runtime%20dependencies-none-brightgreen)

> **Protocol compatibility:** Version 0.1.0 implements the initialization-era
> `2024-11-05` method set. Upstreams use standard stdio. Callers use this
> project's synchronous JSON-RPC-over-HTTP transport. It is not the standard
> 2024 HTTP+SSE transport or the current `2026-07-28` Streamable HTTP transport.
> Do not put it in a current SDK configuration and expect it to work.

## Prove the implemented scope in under a minute

After cloning the repository, run:

```bash
python3 -m mcp_gateway --demo
```

The command starts the bundled stdio server and the real HTTP gateway on an
available loopback port. It proves authentication, policy-filtered discovery,
a namespaced tool call, redacted audit retrieval, and actionable caller errors.
It then stops cleanly. Its temporary access values stay in memory and are not
printed.

The final two output lines state the boundary of that proof:

```text
SCOPE custom synchronous HTTP transport with legacy 2024-11-05 methods
NOT VERIFIED current standard SDK interoperability
```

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

## How it compares to raw servers and generic HTTP proxies

Two simpler alternatives are controls inside each server and a generic HTTP
proxy with no MCP-aware plugin. Their controls and protocol handling live in
different places.

| Capability | Controls in each server | Generic proxy without an MCP plugin | This project |
| --- | --- | --- | --- |
| Understands MCP (`tools/list`, `tools/call`) | Yes, per server | Usually needs a custom body-inspection plugin | Yes |
| One unified, namespaced tool catalog | No | No | Yes |
| Allow and deny by individual tool | Reimplemented per server | Route and method only | Yes |
| One identity shared by policy, limits, and audit | No, per server | Partial | Yes |
| Tool arguments redacted in logs and errors | Do it yourself | No | Yes |
| Audit trail of authenticated tool calls, including denied ones | Do it yourself | Access logs, not tool-aware | Yes |
| Rate limits per client and per tool | Do it yourself | Per route, not per tool | Yes |
| Operational cost | Every server reimplements it | Another service to run and tune | One process, zero dependencies |

A generic HTTP proxy can terminate TLS and rate-limit a path. Distinguishing
`tools/call name=delete_repository` from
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
  library and requires no runtime package install.

## Executable claims

Every implemented capability claimed above maps to a command here.

| Capability | Command that demonstrates it |
| --- | --- |
| Custom HTTP front door, API key authentication, filtered catalog, namespaced call, redacted audit | `python3 -m mcp_gateway --demo` |
| HS256 and RS256 verification, claim checks, key selection, tamper rejection | `python3 -m unittest tests.test_auth` |
| Per-identity and per-role policy, rate limits, rolling quotas | `python3 -m unittest tests.test_policy tests.test_ratelimit` |
| SQLite audit filters and secret redaction | `python3 -m unittest tests.test_audit tests.test_query tests.test_redaction` |
| Multi-upstream routing, catalog pagination, stdio failure handling | `python3 -m unittest tests.test_passthrough tests.test_upstream` |
| Request-size cap, browser-origin checks, strict config, clean lifecycle | `python3 -m unittest tests.test_passthrough tests.test_config tests.test_cli` |
| Three caller failures with recovery actions | `python3 -m mcp_gateway --demo-errors` |
| Zero third-party runtime packages | `python3 -c "import tomllib; print(tomllib.load(open('pyproject.toml','rb'))['project']['dependencies'])"` |
| Entire repository contract | `python3 -m unittest discover -s tests -t .` |

These commands prove the custom transport described here. They do not prove
compatibility with current standard SDKs.

## Run a persistent local instance

Requires Python 3.10 or newer. There is nothing to install.
Run the one-command proof above first. Then create an operator-controlled
configuration for a process that stays up:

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
curl --fail-with-body --silent --show-error http://127.0.0.1:8080/mcp \
  -H 'X-API-Key: example-key-for-alice' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

# Call one of them.
curl --fail-with-body --silent --show-error http://127.0.0.1:8080/mcp \
  -H 'X-API-Key: example-key-for-alice' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call",
       "params":{"name":"demo__echo","arguments":{"text":"hello"}}}'

# Read the audit trail (the "ops" identity has the admin role).
curl --fail-with-body --silent --show-error http://127.0.0.1:8080/audit \
  -H 'X-API-Key: example-key-for-ops'
```

The persistent example uses port `8080`. If startup says that port is busy,
change `server.port` in `config.json`, validate again, and use the same port in
the three commands above. The one-command proof avoids this conflict by asking
the operating system for an available port.

## Failure drills and fixes

Run three real caller failures against an ephemeral local gateway:

```bash
python3 -m mcp_gateway --demo-errors
```

| Failure shown | Cause | Fix named by the response |
| --- | --- | --- |
| `missing credentials` | The request has no accepted authentication header. | Send an API key or Authorization header configured for this gateway. |
| `invalid JSON` | The request body is truncated or is not UTF-8 JSON. | Send valid UTF-8 JSON. |
| `access to this tool is not permitted` | The caller is authenticated but policy denies the namespaced tool. | Ask the operator to allow that tool for the caller or role. |

Common startup failures are also actionable:

| Error starts with | Cause | Next action |
| --- | --- | --- |
| `configuration error: configuration file not found` | The path after `--config` does not exist. | Fix the path, then rerun the printed `--check-config` command. |
| `server error: could not listen on` | The configured address or port is unavailable. | Stop the listener or choose an available `server.port`, then start again. |
| `startup error:` | An enabled stdio command is missing, exits, times out, or rejects the legacy revision. | Verify every enabled command and working directory, validate, then retry. |

To reproduce the first startup failure safely:

```bash
python3 -m mcp_gateway --config does-not-exist.json --check-config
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

## Design decision and tradeoff

The deliberate decision is a standard-library-only, single-process control
pipeline with legacy stdio upstreams and a small custom synchronous HTTP edge.
That choice gives the narrow intended operator a no-install demo and a compact
code path to inspect instead of a framework, database service, and plugin
stack.

The tradeoff is interoperability and scale. This process has no current
Streamable HTTP edge, no shared limit state, no upstream isolation, and fewer
token algorithms than a full gateway platform. Use a current protocol gateway
instead when standard SDK support, horizontal scale, container isolation,
central telemetry, or a managed registry matters.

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

## Dependency policy

Runtime dependencies are deliberately empty. `setuptools==84.0.0` is the only
third-party build input and is pinned to the latest public release checked on
2026-08-12. The optional container pins a reviewed Wolfi Python 3.14 image by
digest instead of following a moving tag. That final image has no package
manager or shell and runs as UID 65532. Nothing is intentionally held back.

Verify the package state with:

```bash
pip-audit .
python3 -m pip index versions setuptools --disable-pip-version-check
docker build -t mcp-gateway:local .
docker save --output /tmp/mcp-gateway-image.tar mcp-gateway:local
docker run --rm \
  --mount type=bind,src=/tmp/mcp-gateway-image.tar,dst=/scan/image.tar,readonly \
  aquasec/trivy@sha256:7cced7cae583819fc7806d4cbc0dbbc7cad18b99f7d3e235192e6da8c091045c \
  image --input /scan/image.tar --scanners vuln \
  --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --exit-code 1 --no-progress
```

`pip-audit` and the image scanner are review tools, not runtime dependencies.
The scanner command checks every reported severity and fails if it finds one.
Re-resolve and re-scan both pinned image digests during each dependency review.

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
  demo.py        ephemeral end-to-end proof with no printed access values
  app.py         wires configuration into a ready gateway
docs/            architecture and threat model
scripts/         key hashing and publishing helpers
tests/           the test suite
```

## What it does not do and who should not use it

Do not use this repository as the endpoint for a current standard SDK. Do not
use it as an Internet-facing production gateway, a multi-instance limiter, or a
sandbox for untrusted upstream code. Those needs require a current protocol
gateway with an interoperability suite, TLS, shared state, and process or
container isolation.

The implemented limits are:

- The incoming HTTP endpoint is a project-specific synchronous transport for the
  `2024-11-05` method set. It does not implement the standard 2024 HTTP+SSE
  transport, 2025+ Streamable HTTP, or the current per-request protocol-version
  negotiation and discovery flow. Standard current MCP clients will need a
  compatible adapter. This is the main interoperability gap.
- Upstreams are spoken to over stdio. An HTTP upstream transport is a natural
  extension, but is not implemented.
- OAuth2 verification covers HS256 and RS256, which together fit shared-secret
  and JWKS-based identity providers. Elliptic-curve algorithms (ES256, EdDSA)
  are not implemented; an RS256 issuer is the supported asymmetric path. The
  gateway validates configured bearer JWTs. It does not implement authorization
  flows, dynamic client registration, discovery, or token issuance.
- Rate-limit and quota state is in memory, which is correct for a single
  instance. Running several instances behind a load balancer would want a shared
  store.

## License

MIT. See [LICENSE](LICENSE).
