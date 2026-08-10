# The runtime has no third-party dependencies, so there is nothing to install.
# The image just carries the package and runs it as an unprivileged user.
# The digest was resolved and rebuilt on 2026-08-10. Pinning it makes the
# reviewed container input reproducible instead of silently following a tag.
FROM python:3.12-slim@sha256:229a2c5bfa27522db7815ea81f9bed70af17ccb9de9fc7ad142b1877b5830d36

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY mcp_gateway ./mcp_gateway

# Run as a non-root user and give it a writable directory for the audit store.
RUN useradd --create-home --uid 10001 gateway \
    && mkdir -p /app/data \
    && chown -R gateway:gateway /app
USER gateway

EXPOSE 8080

# Mount your configuration at /app/config.json (read-only is fine).
ENTRYPOINT ["python", "-m", "mcp_gateway", "--config", "/app/config.json"]
