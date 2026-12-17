"""Reference client: derives keys, signs envelopes, and talks to the server."""

from .session import VaultClient

__all__ = ["VaultClient"]
