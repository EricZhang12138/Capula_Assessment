"""Protocol constants and canonical encodings shared by the client and server.

Everything in this module is part of the *wire contract*. The client and the
server MUST agree on every value here, or signatures won't verify and vaults
won't decrypt. Changing any of these constants is a breaking protocol change and
should come with a ``PROTOCOL_VERSION`` bump (old vaults would no longer be
recoverable, because the derived keys would differ).
"""

from __future__ import annotations

import base64
import binascii
import unicodedata

# --------------------------------------------------------------------------- #
# Versioning / domain separation
# --------------------------------------------------------------------------- #
PROTOCOL_VERSION = "v1"

# Context strings are mixed into signatures / KDFs / AEAD so that bytes produced
# for one purpose can never be reinterpreted for another (domain separation).
ENVELOPE_CONTEXT = b"vaultbackup/v1/envelope"          # signed-message prefix
KDF_SIGNING_INFO = b"vaultbackup/v1/ed25519-signing"   # HKDF info -> signing key
KDF_VAULT_INFO = b"vaultbackup/v1/vault-aead"          # HKDF info -> vault key
VAULT_AAD_PREFIX = b"vaultbackup/v1/vault:"            # AEAD associated data

KEY_ALGORITHM = "ed25519"

# --------------------------------------------------------------------------- #
# Key-derivation parameters (part of the protocol — see module docstring)
# --------------------------------------------------------------------------- #
# scrypt is memory-hard. The master password is the SOLE secret protecting a
# zero-knowledge vault, and the salt (the email) is public — so if the database
# leaks, an attacker can brute-force the password fully offline. We therefore
# size scrypt for an offline-resistant *long-term* secret, not interactive
# login: N=2^17 (~128 MiB working set), matching current OWASP guidance.
SCRYPT_N = 2 ** 17        # CPU/memory cost (must be a power of two)
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_LENGTH = 32        # bytes of master secret

ED25519_SEED_LEN = 32
ED25519_PUBLIC_KEY_LEN = 32
VAULT_KEY_LEN = 32        # AES-256
AEAD_NONCE_LEN = 12       # AES-GCM nonce
VAULT_BLOB_VERSION = 1    # first byte of the client vault blob

# --------------------------------------------------------------------------- #
# Replay / limits
# --------------------------------------------------------------------------- #
# Nonces are millisecond client clocks. A request is accepted only if its nonce
# is (a) not in the future beyond FUTURE_GRACE_MS, (b) not older than
# MAX_CLOCK_SKEW_MS, and (c) strictly greater than the last nonce the account
# used. The asymmetric future bound is critical: it stops a fast/attacker clock
# from pushing the persisted high-water mark ahead of real time, which would
# otherwise lock out every honestly-timestamped request until the clock catches
# up. Capping the future bound to a couple of seconds means any such lockout is
# at most FUTURE_GRACE_MS, while still tolerating backward skew up to the window.
MAX_CLOCK_SKEW_MS = 5 * 60 * 1000          # accept nonces up to 5 min in the past
FUTURE_GRACE_MS = 2 * 1000                 # ...but at most 2 s in the future
MAX_VAULT_BYTES = 1 * 1024 * 1024          # 1 MiB opaque blob ceiling
MAX_REQUEST_BYTES = 4 * 1024 * 1024        # hard HTTP body cap (DoS guard)


# --------------------------------------------------------------------------- #
# Normalisation — both sides must normalise identically before hashing/signing
# --------------------------------------------------------------------------- #
def normalize_email(email: str) -> str:
    """Canonical email form used as KDF salt, DB key, and signed identity."""
    return unicodedata.normalize("NFKC", email).strip().lower()


def normalize_password(password: str) -> str:
    """NFKC so visually identical passwords derive identical keys across OSes."""
    return unicodedata.normalize("NFKC", password)


# --------------------------------------------------------------------------- #
# Base64 helpers (standard alphabet, strict decode)
# --------------------------------------------------------------------------- #
def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(text: str) -> bytes:
    """Strict standard-base64 decode. Raises ValueError on malformed input."""
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid base64") from exc


# --------------------------------------------------------------------------- #
# Canonical signed message
# --------------------------------------------------------------------------- #
def build_signing_input(email: str, payload_b64: str, nonce: int) -> bytes:
    """Deterministic bytes the signature must cover.

    The signature covers every envelope field except the signature itself:
    the (normalised) email, the exact base64 ``payload`` string, and the nonce.

    We sign the *base64 text* of the payload (not the decoded JSON) so there is
    exactly one byte representation both sides can reproduce without needing a
    canonical-JSON implementation. Fields are newline-joined; none of them can
    contain a newline (base64 alphabet, a normalised email, and a decimal
    integer), so the separation is unambiguous.
    """
    return b"\n".join(
        [
            ENVELOPE_CONTEXT,
            normalize_email(email).encode("utf-8"),
            payload_b64.encode("ascii"),
            str(int(nonce)).encode("ascii"),
        ]
    )
