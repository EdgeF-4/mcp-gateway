"""Wire a validated configuration into a ready-to-run gateway.

This is the single place where configuration sections are turned into the
control-plane components and attached to the gateway. Keeping the wiring here
means the gateway core never has to know how a component is configured, only how
to call it.
"""

from .auth import build_authenticator
from .gateway import Gateway
from .policy import PolicyEngine
from .ratelimit import RateLimiter


def build_gateway(config):
    """Construct a :class:`Gateway` and attach the components its config enables."""
    gateway = Gateway(config)

    if config.auth is not None and config.auth.enabled:
        gateway.authenticator = build_authenticator(config.auth)

    if config.policy is not None:
        gateway.policy = PolicyEngine(config.policy, config.routing.namespace_separator)

    if config.rate_limits is not None:
        gateway.limiter = RateLimiter(config.rate_limits)

    # The remaining control-plane component (audit and redaction) is attached
    # here once its configuration section is introduced.
    return gateway
