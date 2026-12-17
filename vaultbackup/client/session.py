"""The reference client.

A ``VaultClient`` is created from an email + master password. From those two
inputs alone it derives the Ed25519 signing key (to authenticate requests) and
the AES vault key (to encrypt the vault) — so recovery needs nothing else.

The client is intentionally thin: it builds envelopes, signs the canonical
message from :mod:`vaultbackup.protocol`, and does the vault encryption locally.
The server only ever sees ciphertext and signatures.
"""

from __future__ import annotations

import json
import time
from typing import Optional

import httpx

from .. import crypto
from .. import protocol as P


class VaultError(RuntimeError):
    """Raised when the server rejects a request (carries code + message)."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"[{status} {code}] {message}")
        self.status = status
        self.code = code
        self.message = message


class VaultClient:
    def __init__(
        self,
        base_url: str,
        email: str,
        master_password: str,
        http: Optional[httpx.Client] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.email = P.normalize_email(email)
        self.keys = crypto.derive_keys(master_password, email)
        self._http = http or httpx.Client(timeout=10.0)
        self._owns_http = http is None
        self._last_nonce = 0  # strictly-increasing within this session

    # -- lifecycle --------------------------------------------------------- #
    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def __enter__(self) -> "VaultClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    @property
    def public_key_b64(self) -> str:
        return P.b64encode(self.keys.public_key_raw)

    # -- bootstrap --------------------------------------------------------- #
    def register(self) -> dict:
        return self._post(
            "/register",
            {
                "email": self.email,
                "public_key": self.public_key_b64,
                "key_algorithm": P.KEY_ALGORITHM,
            },
        )

    def verify(self, token: str) -> dict:
        return self._post("/verify", {"email": self.email, "token": token})

    # -- authenticated operations ----------------------------------------- #
    def store(self, plaintext_vault: bytes) -> dict:
        """Encrypt the vault locally, then store the opaque blob."""
        blob = crypto.encrypt_vault(self.keys.vault_key, plaintext_vault, self.email)
        envelope = self.build_envelope({"type": "store", "vault": P.b64encode(blob)})
        return self._post_envelope(envelope)

    def retrieve(self) -> bytes:
        """Fetch and locally decrypt the vault, returning the plaintext."""
        envelope = self.build_envelope({"type": "retrieve"})
        response = self._post_envelope(envelope)
        blob = P.b64decode(response["vault"])
        return crypto.decrypt_vault(self.keys.vault_key, blob, self.email)

    # -- envelope construction (public so the demo can craft replay/tamper) - #
    def next_nonce(self) -> int:
        """Millisecond clock, forced strictly increasing within the session."""
        nonce = int(time.time() * 1000)
        if nonce <= self._last_nonce:
            nonce = self._last_nonce + 1
        self._last_nonce = nonce
        return nonce

    def build_envelope(self, payload: dict) -> dict:
        payload_b64 = P.b64encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        nonce = self.next_nonce()
        signing_input = P.build_signing_input(self.email, payload_b64, nonce)
        signature = crypto.sign(self.keys.signing_key, signing_input)
        return {
            "email": self.email,
            "payload": payload_b64,
            "nonce": nonce,
            "signature": P.b64encode(signature),
        }

    def post_raw_envelope(self, envelope: dict) -> httpx.Response:
        """POST an envelope dict verbatim (used to demonstrate replay/tamper)."""
        return self._http.post(f"{self.base_url}/vault", json=envelope)

    # -- HTTP plumbing ----------------------------------------------------- #
    def _post(self, path: str, body: dict) -> dict:
        return self._unwrap(self._http.post(f"{self.base_url}{path}", json=body))

    def _post_envelope(self, envelope: dict) -> dict:
        return self._unwrap(self.post_raw_envelope(envelope))

    @staticmethod
    def _unwrap(response: httpx.Response) -> dict:
        if response.is_success:
            return response.json()
        try:
            err = response.json()["error"]
            raise VaultError(response.status_code, err["code"], err["message"])
        except (KeyError, ValueError):
            raise VaultError(response.status_code, "http_error", response.text)
