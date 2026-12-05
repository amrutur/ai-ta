"""Role resolution, v1 compatibility, tokens and the require_* dependencies."""

import datetime as dt

import jwt
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from starlette.middleware.sessions import SessionMiddleware

import config
from tests.v2.conftest import ADMIN, bearer
from v2 import authz
from v2.authz import resolve_course_access

CH = "iisc-2026-jan-cp260"


@pytest.fixture
def seeded(fdb):
    fdb.seed(f"courses/{CH}", {"course_name": "Robotics", "instructor_gmail": "Prof@IISc.ac.in",
                               "ta_email": "ta@iisc.ac.in"})
    fdb.seed(f"courses/{CH}/Students/legacy@student.in", {"name": "Legacy"})
    return fdb


# ---------------------------------------------------------------------------
# resolve_course_access
# ---------------------------------------------------------------------------

async def test_legacy_roles(seeded, store):
    a = await resolve_course_access(store, "prof@iisc.ac.in", CH)
    assert (a.role, a.status, a.source) == ("instructor", "active", "legacy")
    assert (await resolve_course_access(store, "TA@iisc.ac.in", CH)).role == "ta"
    assert (await resolve_course_access(store, "legacy@student.in", CH)).role == "student"
    none = await resolve_course_access(store, "stranger@x.com", CH)
    assert none.role is None and not none.active


async def test_member_doc_overrides_legacy(seeded, store):
    await store.set_member(CH, "legacy@student.in", "student", "removed", "manual")
    a = await resolve_course_access(store, "legacy@student.in", CH)
    assert a.status == "removed" and not a.active


async def test_pending_member_not_active(seeded, store):
    await store.set_member(CH, "new@student.in", "student", "pending", "manual")
    a = await resolve_course_access(store, "new@student.in", CH)
    assert a.status == "pending" and not a.at_least("student")


async def test_role_ordering(seeded, store):
    await store.set_member(CH, "t@x.in", "ta", "active", "manual")
    a = await resolve_course_access(store, "t@x.in", CH)
    assert a.at_least("student") and a.at_least("ta") and not a.at_least("instructor")


async def test_unknown_course_404(store):
    with pytest.raises(Exception) as ei:
        await resolve_course_access(store, "a@b.c", "nope")
    assert getattr(ei.value, "status_code", None) == 404


async def test_set_member_writes_user_index(seeded, store, fdb):
    await store.set_member(CH, "Alice@X.in", "student", "active", "roster", name="Alice")
    assert fdb.dump("courses", CH, "members", "alice@x.in")["role"] == "student"
    assert fdb.dump("users", "alice@x.in", "courses", CH)["status"] == "active"


async def test_set_member_validates(seeded, store):
    with pytest.raises(ValueError):
        await store.set_member(CH, "a@b.c", "owner", "active", "manual")
    with pytest.raises(ValueError):
        await store.set_member(CH, "a@b.c", "student", "maybe", "manual")


async def test_platform_admin_sources(store):
    assert await authz.is_platform_admin(store, ADMIN.upper())
    assert not await authz.is_platform_admin(store, "ops@x.in")
    await store.set_platform_roles("ops@x.in", ["platform_admin"])
    assert await authz.is_platform_admin(store, "ops@x.in")


# ---------------------------------------------------------------------------
# Tokens
# ---------------------------------------------------------------------------

def test_v2_token_roundtrip():
    tok, ttl = authz.issue_access_token("Bob@X.in", "Bob")
    assert ttl == 12 * 3600
    assert authz.verify_bearer(tok) == {"email": "bob@x.in", "name": "Bob"}


def test_v1_token_without_aud_accepted():
    exp = dt.datetime.now(dt.UTC) + dt.timedelta(hours=1)
    tok = jwt.encode({"email": "old@x.in", "name": "Old", "exp": exp}, config.signing_secret_key, algorithm="HS256")
    assert authz.verify_bearer(tok)["email"] == "old@x.in"


@pytest.mark.parametrize("claims, msg", [
    ({"email": "a@b.c", "aud": "someone-else"}, "not issued"),
    ({"email": "a@b.c", "aud": "aita-client", "exp_delta": -10}, "expired"),
    ({"email": "a@b.c"}, "Invalid"),  # no exp
])
def test_bad_tokens(claims, msg):
    claims = dict(claims)
    if "exp_delta" in claims:
        claims["exp"] = int(dt.datetime.now(dt.UTC).timestamp()) + claims.pop("exp_delta")
    elif "aud" in claims:
        claims["exp"] = int(dt.datetime.now(dt.UTC).timestamp()) + 60
    tok = jwt.encode(claims, config.signing_secret_key, algorithm="HS256")
    with pytest.raises(Exception) as ei:
        authz.verify_bearer(tok)
    assert ei.value.status_code == 401 and msg.lower() in ei.value.detail.lower()


def test_wrong_signature_rejected():
    exp = int(dt.datetime.now(dt.UTC).timestamp()) + 60
    tok = jwt.encode({"email": "a@b.c", "exp": exp}, "another-key-another-key-another-key", algorithm="HS256")
    with pytest.raises(Exception) as ei:
        authz.verify_bearer(tok)
    assert ei.value.status_code == 401


# ---------------------------------------------------------------------------
# Dependencies through HTTP
# ---------------------------------------------------------------------------

@pytest.fixture
def dep_client(store, seeded):
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="s")
    app.dependency_overrides[authz.get_store] = lambda: store

    @app.get("/c/{course_handle}/student")
    async def s(acc=Depends(authz.require_course_role("student"))):
        return {"role": acc.role, "admin": acc.via_admin}

    @app.get("/c/{course_handle}/instructor")
    async def i(acc=Depends(authz.require_course_role("instructor"))):
        return {"role": acc.role}

    @app.get("/admin")
    async def a(p=Depends(authz.require_platform_admin)):
        return {"email": p.email}

    return TestClient(app)


@pytest.mark.parametrize("email, path, code", [
    ("prof@iisc.ac.in", "instructor", 200),
    ("prof@iisc.ac.in", "student", 200),
    ("ta@iisc.ac.in", "instructor", 403),
    ("ta@iisc.ac.in", "student", 200),
    ("legacy@student.in", "student", 200),
    ("legacy@student.in", "instructor", 403),
    ("stranger@x.com", "student", 403),
    (ADMIN, "instructor", 200),
])
def test_course_role_matrix(dep_client, email, path, code):
    r = dep_client.get(f"/c/{CH}/{path}", headers=bearer(email))
    assert r.status_code == code, r.text


async def test_pending_gets_specific_message(dep_client, store):
    await store.set_member(CH, "p@x.in", "student", "pending", "manual")
    r = dep_client.get(f"/c/{CH}/student", headers=bearer("p@x.in"))
    assert r.status_code == 403 and "awaiting" in r.json()["detail"]


def test_unknown_course_and_no_auth(dep_client):
    assert dep_client.get("/c/nope/student", headers=bearer("prof@iisc.ac.in")).status_code == 404
    assert dep_client.get(f"/c/{CH}/student").status_code == 401


def test_admin_dependency(dep_client):
    assert dep_client.get("/admin", headers=bearer(ADMIN)).status_code == 200
    assert dep_client.get("/admin", headers=bearer("prof@iisc.ac.in")).status_code == 403
