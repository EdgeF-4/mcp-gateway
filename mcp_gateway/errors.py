"""Exception types used across the gateway."""


class GatewayError(Exception):
    """Base class for every error raised by the gateway."""


class ConfigError(GatewayError):
    """Raised when a configuration file is missing or malformed."""


class AuditError(GatewayError):
    """Raised when the configured audit store cannot be read or written."""


class UpstreamError(GatewayError):
    """Raised when an upstream MCP server fails, times out, or returns an error.

    ``code`` carries the upstream JSON-RPC error code when one is available so
    the gateway can decide how much detail to surface to the caller.
    """

    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code
