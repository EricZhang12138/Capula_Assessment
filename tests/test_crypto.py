"""Unit tests for the shared cryptographic layer."""

from __future__ import annotations

import pytest

from vaultbackup import crypto
from vaultbackup import protocol as P


def test_key_derivation_is_deterministic():
    a = crypto.derive_keys("master-password", "user@example.com")
    b = crypto.derive_keys("master-password", "user@example.com")
    assert a.public_key_raw == b.public_key_raw
    assert a.vault_key == b.vault_key
    assert len(a.public_key_raw) == P.ED25519_PUBLIC_KEY_LEN
    assert len(a.vault_key) == P.VAULT_KEY_LEN


def test_derivation_depends_on_password_and_email():
    base = crypto.derive_keys("pw", "user@example.com")
    assert crypto.derive_keys("PW", "user@example.com").public_key_raw != base.public_key_raw
    assert crypto.derive_keys("pw", "other@example.com").public_key_raw != base.public_key_raw


def test_email_is_normalised_for_derivation():
    a = crypto.derive_keys("pw", "User@Example.com ")
    b = crypto.derive_keys("pw", "user@example.com")
    assert a.public_key_raw == b.public_key_raw


def test_signing_and_vault_keys_are_independent():
    k = crypto.derive_keys("pw", "user@example.com")
    assert k.public_key_raw[:16] != k.vault_key[:16]


def test_sign_verify_roundtrip():
    k = crypto.derive_keys("pw", "user@example.com")
    msg = b"hello"
    sig = crypto.sign(k.signing_key, msg)
    assert crypto.verify(k.public_key_raw, msg, sig)


def test_verify_rejects_tampered_message_and_wrong_key():
    k = crypto.derive_keys("pw", "user@example.com")
    other = crypto.derive_keys("pw2", "user@example.com")
    sig = crypto.sign(k.signing_key, b"hello")
    assert not crypto.verify(k.public_key_raw, b"hello!", sig)
    assert not crypto.verify(other.public_key_raw, b"hello", sig)
    assert not crypto.verify(k.public_key_raw, b"hello", b"not-a-signature")


def test_vault_encrypt_decrypt_roundtrip():
    k = crypto.derive_keys("pw", "user@example.com")
    plaintext = b"super secret vault contents"
    blob = crypto.encrypt_vault(k.vault_key, plaintext, "user@example.com")
    assert plaintext not in blob  # not stored in the clear
    assert crypto.decrypt_vault(k.vault_key, blob, "user@example.com") == plaintext


def test_vault_encryption_uses_a_fresh_nonce_each_time():
    k = crypto.derive_keys("pw", "user@example.com")
    b1 = crypto.encrypt_vault(k.vault_key, b"same", "user@example.com")
    b2 = crypto.encrypt_vault(k.vault_key, b"same", "user@example.com")
    assert b1 != b2  # random nonce => distinct ciphertext under a fixed key


def test_vault_decrypt_fails_with_wrong_key_or_tampered_blob():
    k = crypto.derive_keys("pw", "user@example.com")
    wrong = crypto.derive_keys("pw2", "user@example.com")
    blob = crypto.encrypt_vault(k.vault_key, b"secret", "user@example.com")
    with pytest.raises(Exception):
        crypto.decrypt_vault(wrong.vault_key, blob, "user@example.com")
    tampered = bytearray(blob)
    tampered[-1] ^= 0x01
    with pytest.raises(Exception):
        crypto.decrypt_vault(k.vault_key, bytes(tampered), "user@example.com")
    # associated data (email) is authenticated too
    with pytest.raises(Exception):
        crypto.decrypt_vault(k.vault_key, blob, "someone.else@example.com")


def test_signing_input_covers_all_fields():
    base = P.build_signing_input("user@example.com", "cGF5", 1)
    assert P.build_signing_input("other@example.com", "cGF5", 1) != base
    assert P.build_signing_input("user@example.com", "ZGlmZg==", 1) != base
    assert P.build_signing_input("user@example.com", "cGF5", 2) != base
