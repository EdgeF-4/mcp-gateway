"""A control plane in front of Model Context Protocol servers.

The gateway speaks MCP to clients on one side and to one or more upstream MCP
servers on the other. In between it adds the operational layer that raw MCP
leaves to each individual server: client authentication, per-tool policy, rate
limiting and quotas, audit logging, and redaction of secret-looking values.
"""

from .version import __version__, PROTOCOL_VERSION

__all__ = ["__version__", "PROTOCOL_VERSION"]
