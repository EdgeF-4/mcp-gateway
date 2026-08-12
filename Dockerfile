# The runtime has no third-party dependencies, package manager, or shell.
# This zero-finding Wolfi Python image was resolved and scanned on 2026-08-12.
# Its digest makes the reviewed input reproducible instead of following a tag.
FROM cgr.dev/chainguard/python@sha256:b9d4f6018fddd3261e8552679e7827f495585873869554823796df6e59aefc1d

# The base image's non-root home is writable, including the relative data/
# directory that the gateway creates for its SQLite audit store.
WORKDIR /home/nonroot

COPY --chown=65532:65532 pyproject.toml README.md LICENSE ./
COPY --chown=65532:65532 mcp_gateway ./mcp_gateway

USER 65532:65532

EXPOSE 8080

# Mount your configuration at /home/nonroot/config.json (read-only is fine).
ENTRYPOINT ["/usr/bin/python", "-m", "mcp_gateway", "--config", "/home/nonroot/config.json"]
