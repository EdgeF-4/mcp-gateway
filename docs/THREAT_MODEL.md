# Threat model

This document states what the gateway protects, who it protects against, the
threats it is designed to counter, and the risks it does not. It is deliberately
concrete so an operator can decide whether the gateway fits their setting.

## Assets

- Upstream tools and the data and actions they expose.
- Client credentials (API keys and bearer tokens).
- The audit trail, which records who did what.
- The configuration file, which holds key digests and policy.

## Trust boundaries

- Clients are untrusted until authenticated. The gateway is the boundary between
  an untrusted caller and a trusted set of upstream servers.
- Upstream servers are trusted to behave as their tools describe. The gateway
  does not sandbox them, but it never hands them a client's raw credentials.
- The host running the gateway is trusted. The configuration file and the
  environment that holds the OAuth2 signing secret are part of that trusted base.

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| Unauthenticated access to tools | Authentication is required for `/mcp` when enabled. Missing or bad credentials are refused before any routing happens. |
| A leaked configuration file yields usable keys | API keys are stored only as SHA-256 digests. The OAuth2 signing secret is read from the environment, never written in the file. |
| Forged or tampered bearer tokens | JWTs are verified locally: HS256 with a constant-time HMAC check, RS256 against the issuer's JWKS public key. The accepted algorithm is pinned, so the `alg=none` downgrade and the HS256/RS256 confusion attack are both rejected, and expiry, not-before, issuer, and audience are all checked. |
| A client reaching a tool it should not | Policy is evaluated on every call with deny taking precedence, and the catalog a client sees is filtered to its allowed tools, so disallowed tools are neither listed nor callable. |
| One client overwhelming a backend | Per-client and per-tool token buckets bound burst and sustained rates, and daily quotas bound total volume. |
| A large request body exhausting memory | Requests over `server.max_body_bytes` are refused with `413` from their declared length, before authentication or any read, and the read is clamped so an under-declared length cannot stream past the cap. |
| DNS rebinding against a locally bound gateway | Requests carrying a browser `Origin` are denied unless the exact value appears in `server.allowed_origins`. Non-browser clients normally omit this header. |
| A configuration typo silently disabling a control | Unknown sections and fields are rejected during startup, including nested authentication, policy, limit, and audit fields. |
| Secrets leaking into logs or errors | Arguments are redacted by field name and free text by pattern before anything is written to the audit store or returned in an error. Redaction errs toward over-masking. |
| The audit trail being read by the wrong people | `GET /audit` requires a role listed in `audit.admin_roles`. |
| Injection through audit queries | Queries are fully parameterized; filter values are never concatenated into SQL. |
| An unknown or spoofed tool name being forwarded | Routing is driven by the discovered catalog, so a name that is not a known tool is rejected rather than passed to an upstream. |

## Residual risks and non-goals

- The gateway does not sandbox upstream servers. A malicious or compromised
  upstream can still do whatever its own process is able to do. Run upstreams
  with least privilege.
- Transport security (TLS) is expected to be terminated by a reverse proxy in
  front of the gateway. The gateway speaks plain HTTP and should not be exposed
  directly to a hostile network.
- The incoming HTTP interface is a project-specific synchronous transport for
  the `2024-11-05` method set. It is not the standard HTTP+SSE or Streamable HTTP
  transport and is not directly interoperable with current MCP SDK clients.
- Rate-limit and quota state is per instance and in memory. Several instances
  behind a load balancer would not share limits without an external store.
- Redaction is heuristic. It is a strong secondary defense, not a licence to put
  secrets in tool arguments. The primary defense is not sending them.
- The gateway authenticates and authorizes the caller; it does not by itself
  guarantee the caller's network identity. Pair it with TLS and, where needed,
  mutual TLS or network controls.
- For RS256, the JWKS source is part of the trusted base. Point `jwks_url` at an
  `https` endpoint you control or trust, or pin keys with a local `jwks_path`. A
  fetch failure never discards keys that already verified, so a transient issuer
  outage does not silently widen or narrow what is accepted.

## Operational guidance

- Keep `config.json` at mode `600` and owned by the gateway's user.
- Treat upstream `env` values in `config.json` as sensitive. Prefer a wrapper
  process or another runtime injection mechanism for upstream secrets.
- Rotate API keys by replacing their digests; rotate the OAuth2 secret by
  changing the environment variable and restarting.
- Treat the audit database as sensitive even though it is redacted, and back it
  up with the same care as any access log.
