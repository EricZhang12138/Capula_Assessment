"""Pydantic request/response schemas (FastAPI validates against these)."""

from __future__ import annotations

from pydantic import BaseModel, Field

# Post-parse bounds (defense in depth behind the request-body cap in app.py).
_EMAIL_MAX = 320        # RFC 5321 maximum email length
_KEY_MAX = 128          # base64 of a 32-byte key is 44 chars
_TOKEN_MAX = 256
_PAYLOAD_MAX = 3_000_000  # base64 envelope payload for a <=1 MiB vault (~1.9 MB)
_SIG_MAX = 128          # base64 of a 64-byte signature is 88 chars


class RegisterRequest(BaseModel):
    email: str = Field(max_length=_EMAIL_MAX)
    public_key: str = Field(max_length=_KEY_MAX, description="base64 raw 32-byte Ed25519 key")
    key_algorithm: str = Field(default="ed25519", max_length=32)


class VerifyRequest(BaseModel):
    email: str = Field(max_length=_EMAIL_MAX)
    token: str = Field(max_length=_TOKEN_MAX)


class Envelope(BaseModel):
    """The authenticated request envelope from the specification."""

    email: str = Field(max_length=_EMAIL_MAX)
    payload: str = Field(max_length=_PAYLOAD_MAX, description="base64 UTF-8 JSON request")
    nonce: int
    signature: str = Field(max_length=_SIG_MAX, description="base64 Ed25519 signature")
