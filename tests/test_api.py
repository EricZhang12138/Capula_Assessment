"""API-level tests, including the required rejections.

Spec: "The service should reject invalid signatures, altered requests, and
replayed requests."
"""

from __future__ import annotations

import json
import time

import pytest

from vaultbackup import crypto
from vaultbackup import protocol as P
from vaultbackup.client.session import VaultError


# --------------------------------------------------------------------------- #
# Registration / verification
# --------------------------------------------------------------------------- #
def test_register_returns_mock_token(make_client):
    reg = make_client().register()
    assert reg["status"] == "pending_verification"
    assert reg["verification"]["mock"] is True
    assert reg["verification"]["token"]


def test_cannot_register_an_active_email_twice(make_client):
    c = make_client()
    c.verify(c.register()["verification"]["token"])
    with pytest.raises(VaultError) as e:
        make_client().register()
    assert (e.value.status, e.value.code) == (409, "email_exists")


def test_pending_email_may_be_reregistered(make_client):
    c = make_client()
    c.register()
    reg2 = make_client().register()  # still pending -> allowed, new token
    assert reg2["status"] == "pending_verification"


def test_verify_rejects_bad_token(make_client):
    make_client().register()
    with pytest.raises(VaultError) as e:
        make_client().verify("wrong-token")
    assert (e.value.status, e.value.code) == (400, "invalid_token")


def test_verify_unknown_email(make_client):
    with pytest.raises(VaultError) as e:
        make_client().verify("tok")
    assert e.value.status == 404


# --------------------------------------------------------------------------- #
# Authenticated store / retrieve — happy path
# --------------------------------------------------------------------------- #
def test_store_then_retrieve(verified_client):
    result = verified_client.store(b"vault-bytes")
    assert result["status"] == "stored"
    assert verified_client.retrieve() == b"vault-bytes"


def test_store_overwrites_and_bumps_version(verified_client):
    v1 = verified_client.store(b"one")
    v2 = verified_client.store(b"two")
    assert v2["version"] == v1["version"] + 1
    assert verified_client.retrieve() == b"two"


def test_retrieve_without_stored_vault(verified_client):
    with pytest.raises(VaultError) as e:
        verified_client.retrieve()
    assert (e.value.status, e.value.code) == (404, "vault_not_found")


# --------------------------------------------------------------------------- #
# Authentication / state rejections
# --------------------------------------------------------------------------- #
def test_store_requires_verification(make_client):
    c = make_client()
    c.register()  # registered but NOT verified
    with pytest.raises(VaultError) as e:
        c.store(b"x")
    assert (e.value.status, e.value.code) == (403, "not_verified")


def test_envelope_from_unregistered_email_is_indistinguishable(make_client):
    # Hardened against account enumeration: an unknown email returns the SAME
    # error as a registered email with a bad signature (no existence oracle).
    with pytest.raises(VaultError) as e:
        make_client("ghost@example.com", "pw").store(b"x")
    assert (e.value.status, e.value.code) == (401, "invalid_signature")


# --------------------------------------------------------------------------- #
# The three required rejections
# --------------------------------------------------------------------------- #
def test_rejects_forged_signature(verified_client):
    env = verified_client.build_envelope({"type": "retrieve"})
    sig = bytearray(P.b64decode(env["signature"]))
    sig[0] ^= 0x01
    env["signature"] = P.b64encode(bytes(sig))
    resp = verified_client.post_raw_envelope(env)
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "invalid_signature"


def test_rejects_altered_payload(verified_client):
    verified_client.store(b"original")
    env = verified_client.build_envelope({"type": "retrieve"})
    # Swap in a different payload but keep the old signature.
    env["payload"] = P.b64encode(b'{"type":"store","vault":"QUJD"}')
    resp = verified_client.post_raw_envelope(env)
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "invalid_signature"
    # And the altered store did NOT take effect.
    assert verified_client.retrieve() == b"original"


def test_rejects_replayed_request(verified_client):
    env = verified_client.build_envelope({"type": "retrieve"})
    verified_client.store(b"data")
    env = verified_client.build_envelope({"type": "retrieve"})
    assert verified_client.post_raw_envelope(env).status_code == 200
    resp = verified_client.post_raw_envelope(env)  # exact replay
    assert resp.status_code == 409
    assert resp.json()["error"]["code"] == "replay_detected"


def _signed_envelope(client, payload: dict, nonce: int) -> dict:
    payload_b64 = P.b64encode(json.dumps(payload).encode())
    signing_input = P.build_signing_input(client.email, payload_b64, nonce)
    sig = crypto.sign(client.keys.signing_key, signing_input)
    return {
        "email": client.email,
        "payload": payload_b64,
        "nonce": nonce,
        "signature": P.b64encode(sig),
    }


def test_rejects_stale_nonce(verified_client):
    old_nonce = int(time.time() * 1000) - P.MAX_CLOCK_SKEW_MS - 10_000
    env = _signed_envelope(verified_client, {"type": "retrieve"}, old_nonce)
    resp = verified_client.post_raw_envelope(env)
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "stale_request"


def test_rejects_future_nonce_without_locking_out(verified_client):
    """A future-dated nonce must be rejected AND must not poison the replay
    high-water mark (otherwise honest requests would be locked out)."""
    future = int(time.time() * 1000) + P.MAX_CLOCK_SKEW_MS  # well beyond the grace
    env = _signed_envelope(verified_client, {"type": "retrieve"}, future)
    resp = verified_client.post_raw_envelope(env)
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "stale_request"
    # The account is NOT locked out: normal, correctly-timed ops still work.
    verified_client.store(b"still-works")
    assert verified_client.retrieve() == b"still-works"


def test_rejects_unknown_payload_type(verified_client):
    env = verified_client.build_envelope({"type": "delete"})
    resp = verified_client.post_raw_envelope(env)
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == "unknown_type"


def test_oversized_body_is_rejected_before_parsing(http, monkeypatch):
    monkeypatch.setattr(P, "MAX_REQUEST_BYTES", 50)
    resp = http.post(
        "/register",
        json={"email": "a@b.com", "public_key": "A" * 200, "key_algorithm": "ed25519"},
    )
    assert resp.status_code == 413
    assert resp.json()["error"]["code"] == "payload_too_large"


def test_validation_errors_use_the_error_envelope(http):
    resp = http.post("/register", json={})  # missing required fields
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "invalid_request"


def test_nonce_not_consumed_by_rejected_request(verified_client):
    """A forged request must not advance the replay high-water mark."""
    verified_client.store(b"data")
    env = verified_client.build_envelope({"type": "retrieve"})
    bad = dict(env)
    sig = bytearray(P.b64decode(bad["signature"]))
    sig[0] ^= 0x01
    bad["signature"] = P.b64encode(bytes(sig))
    assert verified_client.post_raw_envelope(bad).status_code == 401
    # The original, well-signed envelope still works afterwards.
    assert verified_client.post_raw_envelope(env).status_code == 200
