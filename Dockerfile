# The runtime has no third-party dependencies, so there is nothing to install.
# The image just carries the package and runs it as an unprivileged user.
FROM python:3.12-slim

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
