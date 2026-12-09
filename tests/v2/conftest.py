"""Fixtures for v2 tests: an isolated app with the v2 router, an in-memory
Firestore, and helpers to sign in via session or bearer token."""

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from starlette.middleware.sessions import SessionMiddleware

import config
from tests.v2 import lti_mock
from tests.v2.fake_firestore import FakeFirestore, FieldFilter, Increment
from v2 import authz, blobstore, console
from v2.app import build_router
from v2.lti import jwks
from v2.store import Store

ADMIN = "admin@test.com"  # matches the mocked config.admin_email in tests/conftest.py


@pytest.fixture
def fdb():
    return FakeFirestore()


@pytest.fixture
def store(fdb):
    return Store(fdb, field_filter=FieldFilter, increment=Increment)


@pytest.fixture
def blobs():
    return blobstore.MemoryBlobStorage()


@pytest.fixture
def app(store, blobs):
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="test-session-secret")
    app.include_router(build_router())
    app.include_router(console.router)
    app.dependency_overrides[authz.get_store] = lambda: store
    app.dependency_overrides[blobstore.get_blob_storage] = lambda: blobs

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


# ---------------------------------------------------------------------------
# LLM and retrieval fakes
# ---------------------------------------------------------------------------

class FakeLLM:
    """Scripted stand-in for v2.llm.GenaiLLM that records every request."""

    def __init__(self):
        from v2.llm import Usage
        self.reply = ["Good start. ", "Think about joints."]
        self.stream_error: Exception | None = None
        self.assessment = ('{"correctness": 0.6, "objectives": ["dof", "bogus"], '
                           '"misconceptions": ["counts links"], "hint_level": 1, "off_topic": false}')
        self.assessment_error: Exception | None = None
        self.grade_reply = "Matches component 1. The total marks is 1.5."
        self.grade_error_for: str | None = None   # substring of the prompt that triggers an error
        self.stream_calls: list[dict] = []
        self.generate_calls: list[dict] = []
        self.usage = Usage(100, 20, 0, 5)
        self.cache_event: dict | None = None  # what GenaiLLM reports when a context cache serves the prefix

    async def stream(self, role, system, messages, preferred=None, prefix=None, cache_label=None):
        from v2.llm import StreamEvent
        self.stream_calls.append({"role": role, "system": system, "messages": messages, "preferred": preferred,
                                  "prefix": prefix or [], "cache_label": cache_label})
        if self.stream_error:
            raise self.stream_error
        for i, t in enumerate(self.reply):
            last = i == len(self.reply) - 1
            yield StreamEvent(t, "fake-tutor", self.usage if last else None,
                              cache=self.cache_event if i == 0 else None)

    async def generate(self, role, system, messages, preferred=None, json_schema=None):
        from v2.llm import Completion, Usage
        self.generate_calls.append({"role": role, "system": system, "messages": messages, "schema": json_schema})
        text = messages[-1].plain_text()
        if role == "utility":
            if self.assessment_error:
                raise self.assessment_error
            return Completion(self.assessment, "fake-small", Usage(50, 10))
        if self.grade_error_for and self.grade_error_for in text:
            raise RuntimeError("boom")
        return Completion(self.grade_reply, "fake-scorer", Usage(200, 30))


RAG_TEXT = "Course notes: a rigid body has six degrees of freedom."


@pytest.fixture
def llm(app):
    from v2.llm import get_llm, get_retriever
    fake = FakeLLM()
    calls = []

    async def retriever(ch, query):
        calls.append((ch, query))
        return RAG_TEXT

    fake.rag_calls = calls
    app.dependency_overrides[get_llm] = lambda: fake
    app.dependency_overrides[get_retriever] = lambda: retriever
    return fake


def ndjson(resp) -> list[dict]:
    import json
    return [json.loads(line) for line in resp.text.splitlines() if line.strip()]


@pytest.fixture(autouse=True)
def _fresh_cache():
    import model_registry
    from v2 import cache
    cache.clear()
    yield
    cache.clear()
    model_registry.reset_state()      # model chains saved by a test must not leak into the next


# ---------------------------------------------------------------------------
# LTI: a mock platform and its registration (tests/v2/lti_mock.py)
# ---------------------------------------------------------------------------

@pytest.fixture
def platform(app, fdb):
    p = lti_mock.MockPlatform()
    jw = jwks.PlatformJwks(fetch=p.fetch)
    app.dependency_overrides[jwks.get_platform_jwks] = lambda: jw
    fdb.seed("orgs/iisc", {"org_id": "iisc", "name": "IISc", "status": "active"})
    return p


@pytest.fixture
def reg(client, platform):
    r = client.post("/v2/platform/lti/registrations", headers=bearer(ADMIN), json={
        "name": "IISc Moodle", "issuer": lti_mock.ISS, "client_id": lti_mock.CLIENT, "auth_login_url": f"{lti_mock.ISS}/auth",
        "auth_token_url": f"{lti_mock.ISS}/token", "jwks_url": f"{lti_mock.ISS}/jwks", "deployment_ids": [lti_mock.DEPLOY],
        "org_id": "iisc", "email_domains": ["iisc.ac.in"]})
    assert r.status_code == 201, r.text
    return r.json()


