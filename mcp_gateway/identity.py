"""The resolved identity of a calling client.

Every request that reaches the gateway is attributed to a ``ClientIdentity``.
When authentication is disabled the gateway attributes requests to a single
shared public identity so the rest of the pipeline can stay uniform.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class ClientIdentity:
    client_id: str
    roles: tuple = ()
    auth_method: str = "none"

    def has_role(self, role):
        return role in self.roles


# Used when authentication is turned off in the configuration.
PUBLIC_IDENTITY = ClientIdentity(client_id="public", roles=("public",), auth_method="none")
