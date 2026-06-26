"""Single source of truth for the package and MCP protocol versions."""

__version__ = "0.1.0"

# The MCP protocol revision the gateway advertises during the initialize
# handshake. Upstreams may negotiate their own revision independently.
PROTOCOL_VERSION = "2024-11-05"
