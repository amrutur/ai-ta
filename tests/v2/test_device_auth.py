"""Device-flow sign-in for notebook clients, and /v2/me."""

import datetime as dt
import re

import pytest

import platform_config
from tests.v2.conftest import bearer, login
from v2 import authz, device_auth


def start(http, client_name="aita-client/0.1 (colab)"):
    r = http.post("/v2/auth/device", json={"client": client_name})
    assert r.status_code == 200, r.text
    return r.json()


def poll(client, device_code):
    return client.post("/v2/auth/token", json={"device_code": device_code})


def approve(client, user_code, decision="approve"):
    page = client.get("/v2/auth/activate", params={"user_code": user_code})
    assert page.status_code == 200, page.text
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    return client.post("/v2/auth/activate", data={"user_code": user_code, "decision": decision, "csrf": csrf})


@pytest.fixture
def clock(monkeypatch):
    """Controllable utcnow for device_auth."""
    # Anchored to real time: issued tokens are verified against the wall clock.
    t = {"now": dt.datetime.now(dt.UTC).replace(microsecond=0) - dt.timedelta(minutes=1)}
    monkeypatch.setattr(device_auth, "utcnow", lambda: t["now"])
    return t


def test_verification_uri_uses_public_origin(client, monkeypatch):
    # Behind Cloud Run the app sees http://; the proxy's scheme, or AITA_PUBLIC_URL, wins.
    monkeypatch.delenv("AITA_PUBLIC_URL", raising=False)
    r = client.post("/v2/auth/device", json={"client": "c"}, headers={"x-forwarded-proto": "https"})
    assert r.json()["verification_uri"] == "https://testserver/v2/auth/activate"
    monkeypatch.setenv("AITA_PUBLIC_URL", "https://aita.example.org/")
    assert start(client)["verification_uri"] == "https://aita.example.org/v2/auth/activate"


def test_happy_path(client, fdb, clock):
    d = start(client)
    assert re.fullmatch(r"[A-Z]{4}-[A-Z]{4}", d["user_code"])
    assert d["verification_uri_complete"].endswith(d["user_code"])
    # Only the hash of the device code is stored.
    assert all(d["device_code"] not in k for k in map("/".join, fdb.docs))

    assert poll(client, d["device_code"]).json()["error"] == "authorization_pending"

    login(client, "Alice@Uni.edu", "Alice")
    r = approve(client, d["user_code"])
    assert "Connected" in r.text

    clock["now"] += dt.timedelta(seconds=6)
    tok = poll(client, d["device_code"])
    assert tok.status_code == 200, tok.text
    body = tok.json()
    assert body["email"] == "alice@uni.edu" and body["token_type"] == "Bearer"
    assert authz.verify_bearer(body["access_token"])["email"] == "alice@uni.edu"
    assert fdb.dump("users", "alice@uni.edu")["name"] == "Alice"

    # Single use.
    clock["now"] += dt.timedelta(seconds=6)
    assert poll(client, d["device_code"]).json()["error"] == "invalid_grant"


def test_slow_down(client, clock):
    d = start(client)
    assert poll(client, d["device_code"]).json()["error"] == "authorization_pending"
    r = poll(client, d["device_code"]).json()  # immediately again
    assert r["error"] == "slow_down" and r["interval"] == device_auth.poll_interval() + platform_config.get().auth.device_slow_down_step_s


def test_expired(client, clock):
    d = start(client)
    clock["now"] += device_auth.device_code_ttl() + dt.timedelta(seconds=1)
    assert poll(client, d["device_code"]).json()["error"] == "expired_token"
    login(client, "a@b.c")
    assert client.get("/v2/auth/activate", params={"user_code": d["user_code"]}).status_code == 400


def test_denied(client, clock):
    d = start(client)
    login(client, "a@b.c")
    assert "denied" in approve(client, d["user_code"], decision="deny").text
    clock["now"] += dt.timedelta(seconds=6)
    assert poll(client, d["device_code"]).json()["error"] == "access_denied"


def test_unknown_device_code(client):
    assert poll(client, "nope").json()["error"] == "invalid_grant"
    assert client.post("/v2/auth/token", json={}).json()["error"] == "invalid_request"


def test_form_encoded_poll(client, clock):
    d = start(client)
    r = client.post("/v2/auth/token", data={"device_code": d["device_code"],
                                            "grant_type": "urn:ietf:params:oauth:grant-type:device_code"})
    assert r.json()["error"] == "authorization_pending"


def test_activate_requires_login_redirect(client):
    d = start(client)
    r = client.get("/v2/auth/activate", params={"user_code": d["user_code"]}, follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"].startswith("/login?next=%2Fv2%2Fauth%2Factivate%3Fuser_code%3D")


def test_activate_post_requires_csrf(client):
    d = start(client)
    login(client, "a@b.c")
    r = client.post("/v2/auth/activate", data={"user_code": d["user_code"], "decision": "approve", "csrf": "forged"})
    assert r.status_code == 400
    assert poll(client, d["device_code"]).json()["error"] == "authorization_pending"


def test_user_code_normalization():
    assert device_auth.normalize_user_code("bcdf ghjk") == "BCDF-GHJK"
    assert device_auth.normalize_user_code("BCDF-GHJ") == ""
    assert device_auth.normalize_user_code(None) == ""


def test_code_entry_form_when_no_code(client):
    login(client, "a@b.c")
    r = client.get("/v2/auth/activate")
    assert r.status_code == 200 and 'name="user_code"' in r.text


def test_html_is_escaped(client):
    d = start(client, client_name="<b>x</b>")
    login(client, "a@b.c")
    page = client.get("/v2/auth/activate", params={"user_code": d["user_code"]}).text
    assert "<b>x</b>" not in page and "&lt;b&gt;" in page


# ---------------------------------------------------------------------------
# /v2/me
# ---------------------------------------------------------------------------

def test_me_lists_courses_with_roles(client, fdb, store):
    import asyncio
    fdb.seed("courses/c1", {"course_name": "One", "instructor_gmail": "prof@x.in"})
    fdb.seed("courses/c2", {"course_name": "Two", "enrollment_mode": "approval"})
    fdb.seed("courses/c3", {"course_name": "Three"})
    fdb.seed("courses/default_values", {"ai_model": "x"})
    fdb.seed("courses/c3/Students/prof@x.in", {})
    asyncio.run(store.set_member("c2", "prof@x.in", "student", "pending", "manual"))

    r = client.get("/v2/me", headers=bearer("prof@x.in", "Prof"))
    assert r.status_code == 200
    body = r.json()
    assert body["email"] == "prof@x.in" and body["platform_admin"] is False
    got = {c["course_handle"]: (c["role"], c["status"]) for c in body["courses"]}
    assert got == {"c1": ("instructor", "active"), "c2": ("student", "pending"), "c3": ("student", "active")}


def test_me_session_auth_and_unauthenticated(client):
    assert client.get("/v2/me").status_code == 401
    login(client, "s@x.in", "S")
    assert client.get("/v2/me").json()["email"] == "s@x.in"
