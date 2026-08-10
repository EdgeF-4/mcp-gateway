"""Single source of truth for the package and MCP protocol versions."""

__version__ = "0.1.0"

# The initialization-era MCP protocol revision supported by this release. The
# incoming HTTP transport is project-specific; upstream stdio uses this revision.
PROTOCOL_VERSION = "2024-11-05"
