"""The web console shell (phase 8 step 1): serving, sign-in, the CSRF guard, /v2/me orgs."""

from fastapi.testclient import TestClient

from tests.v2.conftest import ADMIN, bearer, login
from v2 import console


def test_signed_out_is_sent_to_sign_in_and_back(client):
    r = client.get("/console/courses/c1?tab=grades", follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"] == "/login?next=%2Fconsole%2Fcourses%2Fc1%3Ftab%3Dgrades"


def test_shell_served_for_every_console_path(client):
    login(client, "s@test.com")
    for path in ("/console", "/console/", "/console/courses/c1", "/console/anything/else"):
        r = client.get(path)
        assert r.status_code == 200, path
        assert '<main id="main"' in r.text
        assert f"/console/static/app.js?v={console.VERSION}" in r.text
        assert r.headers["cache-control"] == "no-store"
        csp = r.headers["content-security-policy"]
        assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
        assert "'unsafe-inline'" not in csp


def test_static_files(client):
    r = client.get("/console/static/app.js")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/javascript")
    assert r.headers["x-content-type-options"] == "nosniff"
    again = client.get("/console/static/app.js", headers={"If-None-Match": r.headers["etag"]})
    assert again.status_code == 304
    assert client.get("/console/static/app.css").headers["content-type"].startswith("text/css")
    for bad in ("missing.js", "..%2Fconsole.py", ".hidden.js", "console.py"):
        assert client.get(f"/console/static/{bad}").status_code == 404, bad


def test_signout_clears_the_session(client):
    login(client, "s@test.com")
    assert client.get("/v2/me").status_code == 200
    r = client.get("/console/signout")
    assert r.status_code == 200 and "Signed out" in r.text
    assert client.get("/v2/me").status_code == 401


# --------------------------------------------------------------- CSRF guard

def _org_body():
    return {"org_id": "iisc", "name": "IISc"}


def test_session_write_needs_the_console_header(client):
    login(client, "a@test.com")
    r = client.post("/v2/orgs", json=_org_body())
    assert r.status_code == 403 and "console" in r.json()["detail"]
    ok = client.post("/v2/orgs", json=_org_body(), headers={"X-AITA-Console": "1"})
    assert ok.status_code == 201


def test_session_write_from_another_site_is_refused(client):
    login(client, "a@test.com")
    for origin in ("https://evil.example", "null"):
        r = client.post("/v2/orgs", json=_org_body(),
                        headers={"X-AITA-Console": "1", "Origin": origin})
        assert r.status_code == 403, origin
    same = client.post("/v2/orgs", json=_org_body(),
                       headers={"X-AITA-Console": "1", "Origin": "http://testserver"})
    assert same.status_code == 201


def test_reads_and_bearer_writes_are_unaffected(app):
    c = TestClient(app)
    login(c, "a@test.com")
    assert c.get("/v2/me").status_code == 200
    fresh = TestClient(app)    # no session: a notebook client with a token
    r = fresh.post("/v2/orgs", json=_org_body(), headers=bearer("b@test.com"))
    assert r.status_code == 201


# --------------------------------------------------------------- /v2/me orgs

def test_me_lists_my_orgs_with_their_status(client):
    h = bearer("founder@test.com", "Founder")
    assert client.post("/v2/orgs", json=_org_body(), headers=h).status_code == 201
    me = client.get("/v2/me", headers=h).json()
    assert me["orgs"] == [{"org_id": "iisc", "name": "IISc", "role": "org_admin",
                           "status": "active", "org_status": "pending"}]

    # An instructor who asked to join sees the request as pending.
    t = bearer("teacher@test.com")
    assert client.post("/v2/orgs/iisc/join", headers=t).status_code == 200
    assert client.get("/v2/me", headers=t).json()["orgs"][0]["status"] == "pending"

    # The platform approves the org, then the org admin approves the instructor.
    assert client.patch("/v2/platform/orgs/iisc", headers=bearer(ADMIN),
                        json={"status": "active"}).status_code == 200
    assert client.put("/v2/orgs/iisc/members/teacher@test.com", headers=h,
                      json={"role": "instructor", "status": "active"}).status_code == 200
    org = client.get("/v2/me", headers=t).json()["orgs"][0]
    assert (org["status"], org["org_status"]) == ("active", "active")

    # A stranger has no orgs.
    assert client.get("/v2/me", headers=bearer("nobody@test.com")).json()["orgs"] == []


def test_backfill_org_index(client, fdb, store):
    """Memberships written before the index existed are found and added once."""
    import asyncio
    import importlib.util
    from pathlib import Path

    spec = importlib.util.spec_from_file_location(
        "backfill", Path(__file__).parents[2] / "scripts" / "v2_backfill_org_index.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    assert client.post("/v2/orgs", json=_org_body(), headers=bearer("founder@test.com")).status_code == 201
    # An old membership, written straight to the org as before the index.
    asyncio.run(fdb.collection("orgs").document("iisc").collection("members").document("old@test.com")
                .set({"email": "old@test.com", "role": "instructor", "status": "active"}))
    assert client.get("/v2/me", headers=bearer("old@test.com")).json()["orgs"] == []

    assert asyncio.run(mod.backfill(fdb, apply=False)) == [("iisc", "old@test.com")]
    assert asyncio.run(mod.backfill(fdb, apply=True)) == [("iisc", "old@test.com")]
    assert asyncio.run(mod.backfill(fdb, apply=False)) == []
    assert client.get("/v2/me", headers=bearer("old@test.com")).json()["orgs"][0]["role"] == "instructor"
