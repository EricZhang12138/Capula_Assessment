#!/usr/bin/env python3
"""Start the Vault Backup API server.

    python run_server.py

Environment variables:
    VAULT_DB        SQLite file path (default: vaultbackup.db)
    VAULT_HOST      bind host (default: 127.0.0.1)
    VAULT_PORT      bind port (default: 8000)
    VAULT_TLS_CERT  PEM certificate file — enables HTTPS when set with the key
    VAULT_TLS_KEY   PEM private-key file

TLS: for local development you can run over plain HTTP on localhost, or supply a
self-signed cert via VAULT_TLS_CERT/VAULT_TLS_KEY (see README). In a real
deployment TLS is normally terminated at a reverse proxy / load balancer and the
app is reached over the internal network.
"""

from __future__ import annotations

import os

import uvicorn

from vaultbackup.server.app import create_app


def main() -> None:
    db_path = os.environ.get("VAULT_DB", "vaultbackup.db")
    host = os.environ.get("VAULT_HOST", "127.0.0.1")
    port = int(os.environ.get("VAULT_PORT", "8000"))
    cert = os.environ.get("VAULT_TLS_CERT")
    key = os.environ.get("VAULT_TLS_KEY")

    app = create_app(db_path)
    scheme = "https" if cert and key else "http"
    print(f"Vault Backup API on {scheme}://{host}:{port}  (db: {db_path})")
    uvicorn.run(app, host=host, port=port, ssl_certfile=cert, ssl_keyfile=key)


if __name__ == "__main__":
    main()
