"""End-to-end workflow and persistence-across-restart tests."""

from __future__ import annotations

from fastapi.testclient import TestClient

from vaultbackup.client import VaultClient
from vaultbackup.server.app import create_app

BASE_URL = "http://testserver"
VAULT = b'{"entries":[{"site":"example.com","user":"a","password":"b"}]}'


def test_full_workflow(make_client):
    client = make_client("workflow@example.com", "a-strong-master-password")
    # 1-3 register + verify
    client.verify(client.register()["verification"]["token"])
    # 4-5 encrypt + store
    client.store(VAULT)
    # 6-7 retrieve + confirm
    assert client.retrieve() == VAULT


def test_vault_survives_server_restart(db_path):
    email, password = "persist@example.com", "master-pw"

    # First "process": register, verify, store.
    app1 = create_app(db_path)
    with TestClient(app1) as h1:
        c1 = VaultClient(BASE_URL, email, password, http=h1)
        c1.verify(c1.register()["verification"]["token"])
        c1.store(VAULT)
    app1.state.storage.close()

    # Second "process": brand-new app + storage on the SAME db file. The client
    # reconstructs its keys from email + password alone.
    app2 = create_app(db_path)
    with TestClient(app2) as h2:
        c2 = VaultClient(BASE_URL, email, password, http=h2)
        assert c2.retrieve() == VAULT
    app2.state.storage.close()
