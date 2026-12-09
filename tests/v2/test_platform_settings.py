"""Platform administration endpoints for the console (phase 8 step 2)."""

import asyncio

import pytest

import model_registry
from tests.v2.conftest import ADMIN, bearer
from v2 import authz, llm
from v2.lti import jwks as lti_jwks


def admin():
    return bearer(ADMIN, "Ada Admin")


def test_everything_here_is_platform_admin_only(client):
    u = bearer("someone@test.com")
    calls = [("get", "/v2/platform/admins", None), ("get", "/v2/platform/settings", None),
             ("put", "/v2/platform/models", {"model_registry": {}}),
             ("put", "/v2/platform/default-quota", {"monthly_tokens": 5}),
             ("put", "/v2/platform/media-limits", {"media_limits": None}),
             ("post", "/v2/platform/lti/registrations/x/check", None)]
    for method, path, body in calls:
        r = getattr(client, method)(path, headers=u, **({"json": body} if body is not None else {}))
        assert r.status_code == 403, path


def test_admins_lists_the_deployment_admin_first(client):
    assert client.get("/v2/me", headers=admin()).status_code == 200          # records the admin's name
    assert client.post("/v2/platform/admins", json={"email": "ops@test.com"}, headers=admin()).status_code == 200
    admins = client.get("/v2/platform/admins", headers=admin()).json()["admins"]
    assert [(a["email"], a["source"]) for a in admins] == [(ADMIN, "deployment"), ("ops@test.com", "granted")]
    client.post("/v2/platform/admins", json={"email": "ops@test.com", "grant": False}, headers=admin())
    assert [a["email"] for a in client.get("/v2/platform/admins", headers=admin()).json()["admins"]] == [ADMIN]


@pytest.fixture
def probe(monkeypatch):
    """Models whose id contains 'gone' do not answer."""
    seen = []

    async def fake(model, timeout_s=30.0):
        seen.append(model)
        return ("gone" not in model, "404 not found" if "gone" in model else "ok")
    monkeypatch.setattr(model_registry, "probe_model", fake)
    return seen


def test_models_save_probe_and_restore(client, probe):
    s = client.get("/v2/platform/settings", headers=admin()).json()["models"]
    assert s["overrides"] == {} and s["effective"]["tutor"] == s["defaults"]["tutor"]

    r = client.put("/v2/platform/models", headers=admin(),
                   json={"model_registry": {"tutor": ["m-new", "m-backup"], "fast": ["m-lite"]}})
    assert r.status_code == 200, r.text
    assert sorted(probe) == ["m-backup", "m-lite", "m-new"]
    assert model_registry.get_registry()["tutor"] == ["m-new", "m-backup"]       # this instance at once
    s = client.get("/v2/platform/settings", headers=admin()).json()["models"]
    assert s["overrides"]["fast"] == ["m-lite"] and s["effective"]["tutor"] == ["m-new", "m-backup"]
    assert s["effective"]["scoring"] == s["defaults"]["scoring"]

    # A model that doesn't answer: nothing is saved.
    r = client.put("/v2/platform/models", headers=admin(), json={"model_registry": {"tutor": ["m-gone"]}})
    assert r.status_code == 400
    assert r.json()["detail"]["unavailable_models"] == {"m-gone": "404 not found"}
    assert client.get("/v2/platform/settings", headers=admin()).json()["models"]["overrides"]["tutor"] == ["m-new", "m-backup"]

    # {} restores the shipped chains.
    assert client.put("/v2/platform/models", headers=admin(), json={"model_registry": {}}).status_code == 200
    assert model_registry.get_registry()["tutor"] == model_registry.default_chains()["tutor"]


def test_models_validation(client, probe):
    for bad in ({"tutor": []}, {"tutor": ["a", "a"]}, {" ": ["a"]}):
        r = client.put("/v2/platform/models", headers=admin(), json={"model_registry": bad})
        assert r.status_code == 422, bad
    assert probe == []


def test_other_instances_pick_up_saved_models(store, monkeypatch):
    """get_llm syncs the chains from the cached platform config before each request."""
    monkeypatch.setattr(authz, "get_store", lambda: store)
    asyncio.run(store.update_platform_config({"model_registry": {"tutor": ["elsewhere-model"]}}))
    asyncio.run(llm.get_llm())
    assert model_registry.get_registry()["tutor"] == ["elsewhere-model"]


def test_default_quota_and_media_limits(client):
    q = client.put("/v2/platform/default-quota", headers=admin(), json={"monthly_tokens": 2_000_000})
    assert q.status_code == 200 and q.json()["override"] == 2_000_000
    s = client.get("/v2/platform/settings", headers=admin()).json()
    assert s["default_quota"]["override"] == 2_000_000
    assert client.put("/v2/platform/default-quota", headers=admin(), json={"monthly_tokens": None}).json()["override"] is None
    assert client.put("/v2/platform/default-quota", headers=admin(), json={"monthly_tokens": -1}).status_code == 422

    default_mb = s["media_limits"]["defaults"]["video"]["max_mb"]
    r = client.put("/v2/platform/media-limits", headers=admin(), json={"media_limits": {"video": {"max_mb": default_mb * 2}}})
    assert r.status_code == 200 and r.json()["effective"]["video"]["max_mb"] == default_mb * 2
    eff = client.get("/v2/platform/settings", headers=admin()).json()["media_limits"]["effective"]
    assert eff["video"]["max_mb"] == default_mb * 2 and eff["image"] == s["media_limits"]["defaults"]["image"]
    bad = client.put("/v2/platform/media-limits", headers=admin(), json={"media_limits": {"video": {"max_mb": -5}}})
    assert bad.status_code == 422
    assert client.put("/v2/platform/media-limits", headers=admin(), json={"media_limits": None}).json()["override"] is None


def test_lti_registration_check(client, monkeypatch):
    reg = {"name": "IISc Moodle", "issuer": "https://moodle.example", "client_id": "abc",
           "auth_login_url": "https://moodle.example/mod/lti/auth.php",
           "auth_token_url": "https://moodle.example/mod/lti/token.php",
           "jwks_url": "https://moodle.example/mod/lti/certs.php", "deployment_ids": ["1"]}
    reg_id = client.post("/v2/platform/lti/registrations", json=reg, headers=admin()).json()["reg_id"]

    async def good(url):
        return {"keys": [{"kid": "k1"}, {"kid": "k2"}]}

    async def down(url):
        raise ConnectionError("connection refused")

    monkeypatch.setattr(lti_jwks, "http_fetch", good)
    assert client.post(f"/v2/platform/lti/registrations/{reg_id}/check", headers=admin()).json() == {
        "ok": True, "jwks_url": reg["jwks_url"], "keys": ["k1", "k2"]}
    monkeypatch.setattr(lti_jwks, "http_fetch", down)
    r = client.post(f"/v2/platform/lti/registrations/{reg_id}/check", headers=admin()).json()
    assert r["ok"] is False and "connection refused" in r["error"]
    assert client.post("/v2/platform/lti/registrations/nope/check", headers=admin()).status_code == 404
