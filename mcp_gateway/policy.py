"""Per-client, per-tool access policy.

A policy is a default stance (allow or deny) plus an ordered set of rules. Each
rule targets a subject (a client id, a set of roles, or everyone) and lists
allow and deny glob patterns matched against the namespaced tool name, for
example ``demo__read_*``.

Evaluation is deny-by-precedence: if any matching rule denies the tool the call
is refused, regardless of any allow elsewhere. Otherwise an allow match permits
it, and if nothing matches the configured default decides. The same decision
drives catalog visibility, so a client only ever sees the tools it may call.
"""

from fnmatch import fnmatchcase


class _Rule:
    def __init__(self, rule_config):
        self.client_id = rule_config.client_id
        self.roles = tuple(rule_config.roles)
        self.allow = tuple(rule_config.allow)
        self.deny = tuple(rule_config.deny)

    def applies_to(self, identity):
        targeted = False
        if self.client_id is not None and self.client_id != "*":
            targeted = True
            if self.client_id == identity.client_id:
                return True
        if self.roles:
            targeted = True
            if any(role in identity.roles for role in self.roles):
                return True
        if self.client_id == "*":
            return True
        # A rule with no subject selector is global and applies to everyone.
        return not targeted

    def denies(self, name):
        return any(fnmatchcase(name, pattern) for pattern in self.deny)

    def allows(self, name):
        return any(fnmatchcase(name, pattern) for pattern in self.allow)


class PolicyEngine:
    def __init__(self, policy_config, separator):
        self.default_allow = policy_config.default == "allow"
        self.separator = separator
        self._rules = [_Rule(rule) for rule in policy_config.rules]

    def allows(self, identity, server, tool):
        name = f"{server}{self.separator}{tool}"
        applicable = [rule for rule in self._rules if rule.applies_to(identity)]

        for rule in applicable:
            if rule.denies(name):
                return False
        for rule in applicable:
            if rule.allows(name):
                return True
        return self.default_allow
