"""Shared pytest fixtures.

Tests drive the real ASGI app in-process via FastAPI's ``TestClient`` (a
synchronous ``httpx.Client``), so the full HTTP path (routing, validation,
serialization, error handling) is exercised without binding a socket.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from vaultbackup.client import VaultClient
from vaultbackup.server.app import create_app

BASE_URL = "http://testserver"


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "test.db")


@pytest.fixture
def app(db_path):
    return create_app(db_path)


@pytest.fixture
def http(app):
    with TestClient(app) as client:
        yield client


@pytest.fixture
def make_client(http):
    def _make(email="user@example.com", password="master-password-123"):
        return VaultClient(BASE_URL, email, password, http=http)

    return _make


@pytest.fixture
def verified_client(make_client):
    """A client whose account is registered and verified, ready to store."""
    client = make_client()
    reg = client.register()
    client.verify(reg["verification"]["token"])
    return client
