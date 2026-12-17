"""Business logic: registration, verification, and authenticated store/retrieve.

This layer is transport-agnostic (no FastAPI types leak in) so it can be unit
tested directly. It raises :class:`ApiError` for every rejection; ``app.py``
turns those into HTTP responses.
"""

from __future__ import annotations

import json
import secrets
import time

from .. import crypto
from .. import protocol as P
from .errors import AlreadyActive, ApiError
from .models import Envelope
from .storage import Storage


class VaultService:
    def __init__(self, storage: Storage) -> None:
        self.storage = storage

    # ------------------------------------------------------------------ #
    # Bootstrap (unsigned): register + mocked email verification
    # ------------------------------------------------------------------ #
    def register(self, email_in: str, public_key_b64: str, key_algorithm: str) -> dict:
        email = P.normalize_email(email_in)
        if "@" not in email or email.startswith("@") or email.endswith("@"):
            raise ApiError("invalid_request", "invalid email address", 400)
        if key_algorithm != P.KEY_ALGORITHM:
            raise ApiError(
                "invalid_request", f"unsupported key_algorithm: {key_algorithm}", 400
            )
        try:
            public_key = P.b64decode(public_key_b64)
        except ValueError:
            raise ApiError("invalid_request", "public_key is not valid base64", 400)
        if len(public_key) != P.ED25519_PUBLIC_KEY_LEN:
            raise ApiError(
                "invalid_request", "public_key must be a 32-byte ed25519 key", 400
            )

        token = secrets.token_urlsafe(24)
        try:
            self.storage.register_pending(email, public_key, key_algorithm, token)
        except AlreadyActive:
            raise ApiError("email_exists", "email already registered and verified", 409)

        # MOCK email verification: a real deployment emails this token and never
        # returns it in the API response. We return it so the demo/tests can run
        # end-to-end without a mail server.
        return {
            "status": "pending_verification",
            "email": email,
            "verification": {
                "mock": True,
                "token": token,
                "note": "MOCK ONLY: in production this token is emailed, not returned.",
            },
        }

    def verify(self, email_in: str, token: str) -> dict:
        email = P.normalize_email(email_in)
        account = self.storage.get_account(email)
        if account is None:
            raise ApiError("not_found", "email not registered", 404)
        if account.status == "active":
            raise ApiError("already_verified", "account already verified", 409)
        if not self.storage.activate(email, token):
            raise ApiError("invalid_token", "invalid verification token", 400)
        return {"status": "active", "email": email}

    # ------------------------------------------------------------------ #
    # Authenticated operations (signed envelope)
    # ------------------------------------------------------------------ #
    def handle_envelope(self, env: Envelope) -> dict:
        email = P.normalize_email(env.email)
        account = self.storage.get_account(email)

        # 1. Authenticate FIRST, before revealing anything about the account.
        #    The signature covers email + payload + nonce. We look the account up
        #    but verify against a dummy key when it is missing, so an
        #    unauthenticated caller cannot tell "unknown email" from "verified
        #    email, wrong signature" — both fail identically. Only a caller who
        #    actually holds the registered private key gets past this gate.
        try:
            signature = P.b64decode(env.signature)
        except ValueError:
            raise ApiError("invalid_request", "signature is not valid base64", 400)
        public_key = account.public_key if account else crypto.DUMMY_PUBLIC_KEY_RAW
        signing_input = P.build_signing_input(email, env.payload, env.nonce)
        # Always run verify (against a dummy key for unknown emails) so the
        # unknown-account path is not a timing side channel.
        signature_ok = crypto.verify(public_key, signing_input, signature)
        if account is None or not signature_ok:
            # Covers unknown accounts, forged signatures, AND any tampering with
            # a signed field (the recomputed signing_input no longer matches).
            raise ApiError("invalid_signature", "signature verification failed", 401)

        # 2. Only now (signature proven) may we act on account state.
        if account.status != "active":
            raise ApiError("not_verified", "account not verified", 403)

        # 3. Freshness: reject nonces in the future (beyond a small grace) or too
        #    far in the past. The future bound stops a fast clock from poisoning
        #    the replay high-water mark and locking the account out.
        now_ms = int(time.time() * 1000)
        if env.nonce > now_ms + P.FUTURE_GRACE_MS:
            raise ApiError("stale_request", "nonce is too far in the future", 401)
        if now_ms - env.nonce > P.MAX_CLOCK_SKEW_MS:
            raise ApiError("stale_request", "nonce is too old", 401)

        # 4. Decode & structurally validate the payload (before consuming the
        #    nonce, so a malformed-but-authentic request can be retried).
        try:
            payload = json.loads(P.b64decode(env.payload).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise ApiError(
                "invalid_request", "payload is not valid base64-encoded JSON", 400
            )
        if not isinstance(payload, dict) or "type" not in payload:
            raise ApiError(
                "invalid_request", "payload must be a JSON object with a 'type'", 400
            )
        ptype = payload["type"]
        if ptype not in ("store", "retrieve"):
            raise ApiError("unknown_type", f"unsupported request type: {ptype!r}", 400)

        # 5. Anti-replay: atomically require a strictly increasing nonce. This is
        #    the last gate before any state change, so a replayed envelope is
        #    rejected here even though its signature is genuine.
        if not self.storage.check_and_bump_nonce(email, env.nonce):
            raise ApiError(
                "replay_detected",
                "nonce must be strictly greater than the last accepted nonce",
                409,
            )

        if ptype == "store":
            return self._store(email, payload)
        return self._retrieve(email)

    # ------------------------------------------------------------------ #
    def _store(self, email: str, payload: dict) -> dict:
        vault_b64 = payload.get("vault")
        if not isinstance(vault_b64, str):
            raise ApiError(
                "invalid_request", "store payload requires a base64 'vault'", 400
            )
        try:
            blob = P.b64decode(vault_b64)
        except ValueError:
            raise ApiError("invalid_request", "'vault' is not valid base64", 400)
        if len(blob) > P.MAX_VAULT_BYTES:
            raise ApiError(
                "vault_too_large", f"vault exceeds {P.MAX_VAULT_BYTES} bytes", 413
            )
        version = self.storage.put_vault(email, blob)
        return {"status": "stored", "version": version, "bytes": len(blob)}

    def _retrieve(self, email: str) -> dict:
        blob = self.storage.get_vault(email)
        if blob is None:
            raise ApiError("vault_not_found", "no vault stored for this account", 404)
        return {"vault": P.b64encode(blob)}
