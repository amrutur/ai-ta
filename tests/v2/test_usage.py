"""Quota resolution and usage reports."""

import asyncio

from tests.v2.conftest import ADMIN, bearer
from v2 import cache, usage
from v2.llm import Usage

OA = "head@iisc.ac.in"


def record(store, course, tokens):
    asyncio.run(usage.record(store, course=course, course_handle="c1", user="s@x.in", purpose="tutor",
                             role="tutor", model="m", usage=Usage(tokens, 0)))


def test_quota_sources(store, fdb):
    course = {"org_id": "iisc"}
    fdb.seed("orgs/iisc", {"name": "IISc", "status": "active"})
    assert asyncio.run(usage.quota_status(store, course)).limit is None
    fdb.seed("platform/config", {"default_quota": {"monthly_tokens": 1000}})
    cache.clear()  # direct database writes bypass the store's invalidation
    assert asyncio.run(usage.quota_status(store, course)).limit == 1000
    assert asyncio.run(usage.quota_status(store, {})).limit == 1000  # v1 course, no org
    fdb.docs[("orgs", "iisc")]["quota"] = {"monthly_tokens": 200}
    cache.clear()
    record(store, course, 150)
    q = asyncio.run(usage.quota_status(store, course))
    assert (q.limit, q.used, q.exhausted, q.warning) == (200, 150, False, False)
    record(store, course, 50)
    q = asyncio.run(usage.quota_status(store, course))
    assert q.exhausted and "100%" in q.notice()


def test_unassigned_course_usage_is_tracked(store, fdb):
    record(store, {}, 10)
    assert fdb.dump("usage_monthly", f"{usage.UNASSIGNED_ORG}_{usage.month_key()}")["total_tokens"] == 10


def test_record_never_raises(store, monkeypatch):
    async def broken(*a, **k):
        raise RuntimeError("firestore down")
    monkeypatch.setattr(store, "record_usage", broken)
    record(store, {"org_id": "x"}, 1)


def test_usage_endpoints(client, store, fdb):
    client.post("/v2/orgs", json={"org_id": "iisc", "name": "IISc"}, headers=bearer(OA))
    client.patch("/v2/platform/orgs/iisc", json={"status": "active", "quota": {"monthly_tokens": 1000}},
                 headers=bearer(ADMIN))
    record(store, {"org_id": "iisc"}, 250)
    r = client.get("/v2/orgs/iisc/usage", headers=bearer(OA)).json()
    assert (r["quota_tokens"], r["used_tokens"], r["fraction"], r["calls"]) == (1000, 250, 0.25, 1)
    assert r["by_course"]["c1"]["total_tokens"] == 250
    assert client.get("/v2/orgs/iisc/usage", headers=bearer("x@y.in")).status_code == 403
    assert client.get("/v2/orgs/iisc/usage?month=2026-1", headers=bearer(OA)).status_code == 422
    plat = client.get("/v2/platform/usage", headers=bearer(ADMIN)).json()
    assert plat["orgs"][0]["org_id"] == "iisc" and plat["orgs"][0]["total_tokens"] == 250
    assert client.get("/v2/platform/usage", headers=bearer(OA)).status_code == 403


def test_quota_validation(client):
    client.post("/v2/orgs", json={"org_id": "iisc", "name": "IISc"}, headers=bearer(ADMIN))
    r = client.patch("/v2/platform/orgs/iisc", json={"quota": {"monthly_tokens": -5}}, headers=bearer(ADMIN))
    assert r.status_code == 422


def test_settings_are_cached_but_counters_are_not(store, fdb):
    fdb.seed("orgs/iisc", {"name": "IISc", "status": "active", "quota": {"monthly_tokens": 500}})
    course = {"org_id": "iisc"}
    asyncio.run(usage.quota_status(store, course))
    fdb.docs[("orgs", "iisc")]["quota"] = {"monthly_tokens": 1}  # written elsewhere
    record(store, course, 40)
    q = asyncio.run(usage.quota_status(store, course))
    assert (q.limit, q.used) == (500, 40)  # limit from cache, usage fresh
    asyncio.run(store.update_org("iisc", {"quota": {"monthly_tokens": 2}}))  # same-process write invalidates
    assert asyncio.run(usage.quota_status(store, course)).limit == 2
