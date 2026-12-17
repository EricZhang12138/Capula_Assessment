"""Cryptographic primitives shared by the client and server.

All crypto uses PyCA ``cryptography`` (a well-reviewed, widely-used library) —
no hand-rolled primitives. The CLIENT uses every function here; the SERVER only
ever uses :func:`verify` and :func:`load_public_key` (it never derives keys and
never touches the vault key — that is the whole point of the design).

Key derivation (client only)::

    master_password ─┐
                     ├─ scrypt(salt = email) ─► master_secret (32 B)
    email ───────────┘                              │
                                                     ├─ HKDF(info="signing") ─► Ed25519 seed  ─► signing key / public key
                                                     └─ HKDF(info="vault")   ─► AES-256 key   ─► vault encryption
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import protocol as P


@dataclass(frozen=True)
class DerivedKeys:
    """The deterministic material a client derives from its master password."""

    signing_key: Ed25519PrivateKey  # private: signs store/retrieve requests
    public_key_raw: bytes           # 32-byte raw Ed25519 public key (registered)
    vault_key: bytes                # 32-byte AES key (NEVER leaves the client)


def _hkdf(master_secret: bytes, info: bytes, length: int) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=length, salt=None, info=info
    ).derive(master_secret)


def derive_keys(master_password: str, email: str) -> DerivedKeys:
    """Deterministically derive all key material from (email, master password).

    Determinism is what makes "recover with just email + master password"
    possible: no client-side state needs to be persisted or synced.
    """
    password = P.normalize_password(master_password).encode("utf-8")
    salt = P.normalize_email(email).encode("utf-8")

    # One expensive, memory-hard step hardens the low-entropy password...
    master_secret = Scrypt(
        salt=salt,
        length=P.SCRYPT_LENGTH,
        n=P.SCRYPT_N,
        r=P.SCRYPT_R,
        p=P.SCRYPT_P,
    ).derive(password)

    # ...then cheap HKDF expansions split it into independent, domain-separated
    # sub-keys. Compromise of one sub-key does not reveal the other.
    signing_seed = _hkdf(master_secret, P.KDF_SIGNING_INFO, P.ED25519_SEED_LEN)
    vault_key = _hkdf(master_secret, P.KDF_VAULT_INFO, P.VAULT_KEY_LEN)

    signing_key = Ed25519PrivateKey.from_private_bytes(signing_seed)
    public_key_raw = signing_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return DerivedKeys(
        signing_key=signing_key, public_key_raw=public_key_raw, vault_key=vault_key
    )


# --------------------------------------------------------------------------- #
# Signatures
# --------------------------------------------------------------------------- #
def sign(signing_key: Ed25519PrivateKey, message: bytes) -> bytes:
    return signing_key.sign(message)


def load_public_key(public_key_raw: bytes) -> Ed25519PublicKey:
    if len(public_key_raw) != P.ED25519_PUBLIC_KEY_LEN:
        raise ValueError("ed25519 public key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(public_key_raw)


# A fixed, valid public key with no known private key. The server verifies
# against this when an email is unregistered, so an unauthenticated probe cannot
# distinguish "unknown account" from "wrong signature" (both just fail to
# verify). It is NOT a secret — it only equalises the failure path.
DUMMY_PUBLIC_KEY_RAW = (
    Ed25519PrivateKey.from_private_bytes(bytes(P.ED25519_SEED_LEN))
    .public_key()
    .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
)


def verify(public_key_raw: bytes, message: bytes, signature: bytes) -> bool:
    """Constant-time-ish Ed25519 verify. Returns a bool rather than raising."""
    try:
        load_public_key(public_key_raw).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


# --------------------------------------------------------------------------- #
# Vault encryption (CLIENT ONLY — the server never calls these)
# --------------------------------------------------------------------------- #
def encrypt_vault(vault_key: bytes, plaintext: bytes, email: str) -> bytes:
    """AES-256-GCM encrypt the vault. Blob = version(1) || nonce(12) || ct+tag.

    A fresh random nonce per call is mandatory: the vault key is deterministic
    (same key every session), so a reused nonce under AES-GCM would be
    catastrophic. The email is bound as associated data.
    """
    nonce = os.urandom(P.AEAD_NONCE_LEN)
    aad = P.VAULT_AAD_PREFIX + P.normalize_email(email).encode("utf-8")
    ciphertext = AESGCM(vault_key).encrypt(nonce, plaintext, aad)
    return bytes([P.VAULT_BLOB_VERSION]) + nonce + ciphertext


def decrypt_vault(vault_key: bytes, blob: bytes, email: str) -> bytes:
    if not blob or blob[0] != P.VAULT_BLOB_VERSION:
        raise ValueError("unsupported vault blob version")
    nonce = blob[1 : 1 + P.AEAD_NONCE_LEN]
    ciphertext = blob[1 + P.AEAD_NONCE_LEN :]
    aad = P.VAULT_AAD_PREFIX + P.normalize_email(email).encode("utf-8")
    return AESGCM(vault_key).decrypt(nonce, ciphertext, aad)
