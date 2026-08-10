"""A control plane in front of Model Context Protocol servers.

The gateway accepts a project-specific synchronous JSON-RPC HTTP interface on
one side and speaks MCP over stdio to one or more upstream servers on the other.
In between it adds client authentication, per-tool policy, rate limiting and
quotas, audit logging, and redaction of secret-looking values.
"""

from .version import __version__, PROTOCOL_VERSION

__all__ = ["__version__", "PROTOCOL_VERSION"]
