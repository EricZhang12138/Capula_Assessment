"""Secure Password Vault Backup API — zero-knowledge vault backup service.

The server stores an opaque, client-encrypted blob and authenticates mutations
with elliptic-curve (Ed25519) signatures. It can never decrypt the vault.

Sub-packages:
  * ``vaultbackup.protocol`` / ``vaultbackup.crypto`` — the wire protocol and
    cryptographic primitives shared by BOTH the client and the server. Keeping
    them in one place is what guarantees the two sides agree byte-for-byte on
    key derivation, the signed message, and all encodings.
  * ``vaultbackup.server`` — the FastAPI service and its SQLite persistence.
  * ``vaultbackup.client`` — the reference client used by ``demo.py``.
"""

__version__ = "1.0.0"
