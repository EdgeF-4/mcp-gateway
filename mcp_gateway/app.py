"""Wire a validated configuration into a ready-to-run gateway.

This is the single place where configuration sections are turned into the
control-plane components and attached to the gateway. Keeping the wiring here
means the gateway core never has to know how a component is configured, only how
to call it.
"""

from .gateway import Gateway


def build_gateway(config):
    """Construct a :class:`Gateway` and attach the components its config enables."""
    gateway = Gateway(config)
    # Control-plane components (authenticator, policy, limiter, audit, redactor)
    # are attached here as their configuration sections are introduced.
    return gateway
