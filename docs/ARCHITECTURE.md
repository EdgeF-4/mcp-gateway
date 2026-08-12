# Architecture

This document explains how the gateway is put together and how a request flows
through it. The guiding idea is a single, explicit pipeline: each request passes
through the same ordered stages, and each stage is a small module that does one
thing.

## Components

```mermaid
flowchart LR
    C[Custom HTTP client] -->|Synchronous JSON-RPC| S[HTTP server]
    S --> A[Authenticator]
    A --> G[Gateway core]
    G --> P[Policy engine]
    G --> R[Rate limiter]
    G --> U1[(Upstream A: stdio)]
    G --> U2[(Upstream B: stdio)]
    G --> AU[Audit log: SQLite]
    P -.decides.-> G
    R -.decides.-> G
    G -. redacted .-> AU
```

If the diagram does not render, the same structure in text:

```
            +------------------ MCP Gateway -------------------+
            |                                                  |
 HTTP ------>|  HTTP server --> authenticate --> gateway core   |
 client      |                                                  |
            |                                     |   |   |     |
            |                          policy <---+   |   +---> audit (SQLite)
            |                          rate limit <---+         (redacted)
            |                                     |             |
            |                                     v             |
            |                          upstream A / B (stdio)   |
            +--------------------------------------------------+
                                       |            |
                              MCP server 1   MCP server 2
```

| Module | Responsibility |
| --- | --- |
| `server.py` | Accepts HTTP, parses JSON-RPC, hands messages to the core with a resolved identity. |
| `auth.py` | Turns request headers into a `ClientIdentity` (API key or OAuth2 bearer). |
| `gateway.py` | Owns upstreams, builds the unified catalog, and runs the call pipeline. |
| `policy.py` | Decides whether an identity may call a given tool. |
| `ratelimit.py` | Enforces per-client and per-tool buckets and daily quotas. |
| `upstream.py` | Speaks stdio JSON-RPC to one child MCP server. |
| `redaction.py` | Masks secret-looking values. |
| `audit.py` | Records every handled call to SQLite and answers queries. |
| `config.py` | Loads and validates the JSON configuration. |
| `app.py` | Reads the configuration and attaches the enabled components. |

The control-plane components are optional. When a configuration section is
absent the corresponding stage is skipped, so the same pipeline serves a bare
passthrough and a fully locked-down deployment without branching.

The incoming endpoint is a project-specific synchronous HTTP transport for the
initialization-era `2024-11-05` methods. It is not the standard 2024 HTTP+SSE
transport or newer Streamable HTTP transport. Upstream stdio is standard MCP.

## Request lifecycle

For a `tools/call` request:

1. The HTTP server reads the body and resolves the caller's identity. With
   authentication enabled, missing or bad credentials end here with `401`.
2. The gateway looks the namespaced tool up in its catalog. An unknown tool is
   rejected with `METHOD_NOT_FOUND` and never reaches an upstream.
3. The policy engine decides if the identity may call the tool. A refusal
   returns `FORBIDDEN` and is recorded as `denied`.
4. The rate limiter checks the client bucket, the tool bucket if one applies,
   and the daily quota. A refusal returns `RATE_LIMITED` or `QUOTA_EXCEEDED` and
   is recorded.
5. The gateway forwards the call to the owning upstream and waits up to the
   configured timeout.
6. The result, or the upstream error, is recorded with redacted arguments and
   the measured latency, then returned to the client.

For `tools/list`, the gateway returns the unified catalog filtered to the tools
the identity is allowed to call, so catalog visibility always matches policy.

## The unified catalog and routing

At first use the gateway asks each upstream for its tools and builds one
catalog, namespacing each tool as `<server><separator><tool>`. The default
separator is `__`, giving names like `demo__echo`. Routing is the reverse: the
namespaced name is matched against the catalog to find the owning server and the
original tool name, which is what the upstream is actually asked to run. Because
routing is driven by the catalog rather than by string splitting, an unknown
tool is rejected cleanly instead of being forwarded.

## Concurrency

The HTTP server is threaded, so several requests run at once. Each upstream is a
single long-lived child process, and many gateway threads may need it at the
same time. The upstream client handles this with a dedicated reader thread: it
reads every line the child writes and matches each response to its waiting
caller by JSON-RPC id. Writers are serialized with a short lock around id
allocation and the write itself. The audit log shares one SQLite connection
behind a lock, which is ample for a write path that is small next to the
upstream call it accompanies.

## Container layout

The Docker image is built on a digest-pinned Wolfi Python runtime with no shell
or package manager. It copies the package and runs as the base image's
unprivileged UID 65532. There is nothing to install because the application has
no third-party runtime dependencies. The configuration is mounted read-only at
`/home/nonroot/config.json` and the audit database lives in a writable volume
at `/home/nonroot/data`. The process binds the host and port from the
configuration, so a container deployment sets `server.host` to `0.0.0.0`.
Compose publishes the port on host loopback only; remote access should go
through a TLS reverse proxy.
