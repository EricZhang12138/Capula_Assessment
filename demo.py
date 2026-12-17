#!/usr/bin/env python3
"""End-to-end demonstration of the complete workflow.

    python demo.py                     # auto-starts a throwaway local server
    python demo.py --url https://host  # run against an already-running server

Demonstrates every step the specification asks for:

    1. Generate a key pair from the master password
    2. Register an email address and public key
    3. Complete the mocked email-verification process
    4. Encrypt a sample password vault
    5. Store the encrypted vault
    6. Retrieve it
    7. Confirm the retrieved data matches what was stored

...plus the required rejections (invalid signature, altered request, replayed
request) and persistence across a server restart.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import socket
import tempfile
import threading
import time

import httpx
import uvicorn

from vaultbackup import protocol as P
from vaultbackup.client import VaultClient
from vaultbackup.client.session import VaultError
from vaultbackup.server.app import create_app

EMAIL = "grad.candidate@example.com"
MASTER_PASSWORD = "correct horse battery staple"
SAMPLE_VAULT = json.dumps(
    {
        "entries": [
            {"site": "github.com", "user": "alice", "password": "hunter2"},
            {"site": "bank.example", "user": "alice@work", "password": "s3cr3t!"},
        ]
    }
).encode("utf-8")


# --------------------------------------------------------------------------- #
# A tiny controllable server so `python demo.py` is a single command.
# --------------------------------------------------------------------------- #
class BackgroundServer:
    def __init__(self, db_path: str, port: int) -> None:
        config = uvicorn.Config(
            create_app(db_path), host="127.0.0.1", port=port, log_level="warning"
        )
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def start(self, base_url: str) -> None:
        self._thread.start()
        deadline = time.time() + 10
        while time.time() < deadline:
            with contextlib.suppress(Exception):
                if httpx.get(f"{base_url}/health", timeout=1).status_code == 200:
                    return
            time.sleep(0.05)
        raise RuntimeError("server did not become healthy in time")

    def stop(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=10)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def section(title: str) -> None:
    print(f"\n\033[1m=== {title} ===\033[0m")


def ok(msg: str) -> None:
    print(f"  \033[32m✓\033[0m {msg}")


def info(msg: str) -> None:
    print(f"    {msg}")


# --------------------------------------------------------------------------- #
def run_workflow(base_url: str) -> None:
    section("1. Derive key pair from the master password")
    client = VaultClient(base_url, EMAIL, MASTER_PASSWORD)
    ok(f"Derived deterministically from email + master password")
    info(f"email      : {client.email}")
    info(f"public key : {client.public_key_b64}")

    section("2. Register email + public key")
    reg = client.register()
    token = reg["verification"]["token"]
    ok("Registered (account is pending verification)")
    info(f"mock token : {token}")

    section("3. Complete mocked email verification")
    client.verify(token)
    ok("Account verified and active")

    section("4-5. Encrypt the sample vault and store it")
    info(f"plaintext vault ({len(SAMPLE_VAULT)} bytes): {SAMPLE_VAULT.decode()}")
    result = client.store(SAMPLE_VAULT)
    ok(f"Stored encrypted vault (server version {result['version']}, "
       f"{result['bytes']} opaque bytes)")

    section("6-7. Retrieve and confirm it matches")
    recovered = client.retrieve()
    assert recovered == SAMPLE_VAULT, "MISMATCH!"
    ok("Retrieved and decrypted — matches the original exactly")

    section("Security: reject altered / forged / replayed requests")
    # (a) Altered request: tamper the signed payload, keep the signature.
    env = client.build_envelope({"type": "retrieve"})
    tampered = dict(env, payload=P.b64encode(b'{"type":"store","vault":"AAAA"}'))
    _expect_reject(client, tampered, "altered payload", "invalid_signature")
    # (b) Forged signature: flip a byte in the signature.
    sig = bytearray(P.b64decode(env["signature"]))
    sig[0] ^= 0x01
    forged = dict(env, signature=P.b64encode(bytes(sig)))
    _expect_reject(client, forged, "forged signature", "invalid_signature")
    # (c) Replay: send a genuine envelope twice.
    replay_env = client.build_envelope({"type": "retrieve"})
    assert client.post_raw_envelope(replay_env).status_code == 200
    _expect_reject(client, replay_env, "replayed request", "replay_detected")

    client.close()


def _expect_reject(client: VaultClient, env: dict, label: str, code: str) -> None:
    response = client.post_raw_envelope(env)
    body = response.json()
    assert response.status_code >= 400, f"{label} was NOT rejected"
    assert body["error"]["code"] == code, f"{label}: got {body['error']['code']}"
    ok(f"Rejected {label}  →  HTTP {response.status_code} {body['error']['code']}")


def demonstrate_persistence(base_url: str, db_path: str, port: int) -> None:
    """Called only AFTER the original server has been stopped, so the fresh
    server genuinely replaces it on the same database file and port."""
    section("Persistence: data survives a server restart")
    restarted = BackgroundServer(db_path, port)
    restarted.start(base_url)
    ok("Started a fresh server process against the same database file")
    # Same email + master password reconstructs the keys from scratch.
    with VaultClient(base_url, EMAIL, MASTER_PASSWORD) as client2:
        recovered = client2.retrieve()
    assert recovered == SAMPLE_VAULT
    ok("Retrieved the vault again after restart — still intact")
    restarted.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="base URL of a running server (else one is started)")
    args = parser.parse_args()

    if args.url:
        run_workflow(args.url.rstrip("/"))
        print("\n\033[1mAll steps completed successfully.\033[0m")
        return

    tmpdir = tempfile.mkdtemp(prefix="vaultbackup-demo-")
    db_path = os.path.join(tmpdir, "demo.db")
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"

    server = BackgroundServer(db_path, port)
    server.start(base_url)
    try:
        run_workflow(base_url)
    finally:
        server.stop()  # stop BEFORE the restart so the port is actually free

    demonstrate_persistence(base_url, db_path, port)
    print(f"\n\033[1mAll steps completed successfully.\033[0m  (demo db: {db_path})")


if __name__ == "__main__":
    main()
