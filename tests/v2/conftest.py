"""Fixtures for v2 tests: an isolated app with the v2 router, an in-memory
Firestore, and helpers to sign in via session or bearer token."""

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from starlette.middleware.sessions import SessionMiddleware

import config
from tests.v2.fake_firestore import FakeFirestore, FieldFilter
from v2 import authz
from v2.app import build_router
from v2.store import Store

ADMIN = "admin@test.com"  # matches the mocked config.admin_email in tests/conftest.py


@pytest.fixture
def fdb():
    return FakeFirestore()


@pytest.fixture
def store(fdb):
    return Store(fdb, field_filter=FieldFilter)


@pytest.fixture
def app(store):
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="test-session-secret")
    app.include_router(build_router())
    app.dependency_overrides[authz.get_store] = lambda: store

    @app.get("/_test/login")
    async def _login(request: Request, email: str, name: str = "Test User"):
        request.session["user"] = {"email": email, "name": name}
        return {"ok": True}

    return app


@pytest.fixture
def client(app):
    return TestClient(app)


def login(client: TestClient, email: str, name: str = "Test User") -> None:
    assert client.get("/_test/login", params={"email": email, "name": name}).status_code == 200


def bearer(email: str, name: str = "Test User") -> dict:
    token, _ = authz.issue_access_token(email, name)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(autouse=True)
def _signing_key(monkeypatch):
    monkeypatch.setattr(config, "signing_secret_key", "test-secret-key-for-unit-tests-32b!", raising=False)
    monkeypatch.setattr(config, "admin_email", ADMIN, raising=False)
