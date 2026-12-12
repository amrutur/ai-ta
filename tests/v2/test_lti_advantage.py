"""LTI Advantage against a mock platform (IMPLEMENTATION_PLAN phase 6):
service tokens, Deep Linking, AGS line items and scores, NRPS roster sync."""

import asyncio
import datetime as dt
import json
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization

from tests.v2.conftest import ADMIN, bearer
from tests.v2.lti_mock import CLIENT, DEPLOY, INSTRUCTOR, ISS, LEARNER, TA_SUB, launch, rsa_key, setup_course
from v2.lti import ags, services
from v2.lti import keys as tool_keys
from v2.lti import launch as lti_launch

CH = "iisc2026cp260"
AID = "hw1"
LINEITEMS = f"{ISS}/ags/42/lineitems"
NRPS = f"{ISS}/nrps/42"
DL = lti_launch.DL_CLAIM
C = lti_launch.CLAIM


class MockLms:
    """The platform's token endpoint, AGS and NRPS, as an httpx transport."""

    def __init__(self, tool_key):
        self.tool_pub = tool_key.public_key()
        self.tokens: dict[str, list[str]] = {}
        self.assertions: list[dict] = []
        self.lineitems: list[dict] = []
        self.scores: list[tuple[str, dict, str]] = []
        self.roster_pages = [[], []]
        self.fail_scores_for: set[str] = set()
        self.refuse_token = False
        self.strict_timestamps = False      # Moodle: refuse a score not newer, in whole seconds
        self.last_ts: dict[tuple[str, str], int] = {}
        self.requests: list[tuple[str, str]] = []

    def _auth(self, request, scope):
        tok = request.headers.get("authorization", "").removeprefix("Bearer ")
        if scope not in self.tokens.get(tok, []):
            return httpx.Response(401, json={"error": "invalid_token"})
        return None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.requests.append((request.method, url))
        u = urlsplit(url)
        path = f"{u.scheme}://{u.netloc}{u.path}"
        if path == f"{ISS}/token":
            if self.refuse_token:
                return httpx.Response(400, json={"error": "invalid_client"})
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            assert form["grant_type"] == "client_credentials"
            assert form["client_assertion_type"] == services.ASSERTION_TYPE
            claims = jwt.decode(form["client_assertion"], self.tool_pub, algorithms=["RS256"],
                                audience=f"{ISS}/token")
            assert claims["iss"] == claims["sub"] == CLIENT and claims["jti"]
            self.assertions.append(claims)
            tok = f"tok-{len(self.tokens) + 1}"
            self.tokens[tok] = form["scope"].split()
            return httpx.Response(200, json={"access_token": tok, "token_type": "Bearer", "expires_in": 3600})
        if path == LINEITEMS:
            denied = self._auth(request, services.SCOPE_LINEITEM)
            if denied and request.method == "GET":
                denied = self._auth(request, services.SCOPE_LINEITEM_RO)
            if denied:
                return denied
            if request.method == "GET":
                rid = parse_qs(u.query).get("resource_id", [None])[0]
                return httpx.Response(200, json=[i for i in self.lineitems if rid is None or i["resourceId"] == rid])
            assert request.headers["content-type"] == ags.LINEITEM_CT
            body = json.loads(request.content)
            item = {**body, "id": f"{LINEITEMS}/{len(self.lineitems) + 1}?type_id=7"}
            self.lineitems.append(item)
            return httpx.Response(201, json=item)
        if path.startswith(f"{LINEITEMS}/") and not u.path.endswith("/scores"):
            item = next((i for i in self.lineitems if urlsplit(i["id"]).path == u.path), None)
            if item is None:
                return httpx.Response(404)
            if request.method == "GET":
                return httpx.Response(200, json=item)
            if denied := self._auth(request, services.SCOPE_LINEITEM):
                return denied
            assert request.method == "PUT" and request.headers["content-type"] == ags.LINEITEM_CT
            item.clear()
            item.update(json.loads(request.content))
            return httpx.Response(200, json=item)
        if u.path.endswith("/scores"):
            if denied := self._auth(request, services.SCOPE_SCORE):
                return denied
            body = json.loads(request.content)
            if body["userId"] in self.fail_scores_for:
                return httpx.Response(422, text="user not in course")
            if self.strict_timestamps:
                ts = int(dt.datetime.fromisoformat(body["timestamp"].replace("Z", "+00:00")).timestamp())
                if ts <= self.last_ts.get((u.path, body["userId"]), -1):
                    return httpx.Response(409, text="Refusing score with an earlier timestamp")
                self.last_ts[(u.path, body["userId"])] = ts
            self.scores.append((url, body, request.headers["content-type"]))
            return httpx.Response(200)
        if path == NRPS:
            if denied := self._auth(request, services.SCOPE_NRPS):
                return denied
            page = int(parse_qs(u.query).get("page", ["1"])[0])
            headers = {"Link": f'<{NRPS}?page={page + 1}>; rel="next"'} if page < len(self.roster_pages) else {}
            return httpx.Response(200, headers=headers, json={"id": NRPS, "context": {"id": "course-42"},
                                                               "members": self.roster_pages[page - 1]})
        return httpx.Response(404)


@pytest.fixture
def lms(app):
    key = rsa_key("tool")
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    tool_keys.set_tool_keys(tool_keys.parse_keys(pem.decode()))
    m = MockLms(key)
    svc = services.PlatformServices(transport=httpx.MockTransport(m))
    app.dependency_overrides[services.get_platform_services] = lambda: svc
    m.svc = svc
    yield m
    tool_keys.set_tool_keys([])


ALL_SCOPES = [services.SCOPE_LINEITEM, services.SCOPE_LINEITEM_RO, services.SCOPE_SCORE]


@pytest.fixture
def course(client, platform, reg, lms, fdb):
    """An LMS-created course with a published 10-point assignment."""
    assert setup_course(client, platform, **{lti_launch.AGS_CLAIM: {
        "lineitems": LINEITEMS, "scope": ALL_SCOPES}}).status_code == 200
    fdb.seed(f"courses/{CH}/assignments/{AID}", {
        "assignment_id": AID, "title": "Kinematics", "status": "published",
        "assignment": {"format": "aita", "total_points": 10, "questions": []}})
    return CH


def student(client, platform, sub, email, **claims):
    r, _, _ = launch(client, platform, sub=sub, email=email, **claims)
    assert r.status_code == 200, r.text
    return email


def graded(fdb, email, total, released=False):
    fdb.seed(f"courses/{CH}/assignments/{AID}/submissions/{email}", {
        "student": email, "attempt": 1, "status": "graded",
        "grade": {"total": total, "max": 10.0, "questions": {}, "graded_at": "t", "released": released}})


def release(client, on=True):
    r = client.post(f"/v2/courses/{CH}/assignments/{AID}/grades/release", headers=bearer("prof@iisc.ac.in"),
                    json={"release": on})
    assert r.status_code == 200, r.text
    return r.json()


# ---------------------------------------------------------------------------
# Service tokens
# ---------------------------------------------------------------------------

def test_service_token_assertion_cache_and_retry(lms, reg):
    svc = lms.svc
    full = {**reg, "reg_id": reg["reg_id"]}
    t1 = asyncio.run(svc.token(full, [services.SCOPE_NRPS]))
    assert asyncio.run(svc.token(full, [services.SCOPE_NRPS])) == t1 and svc.token_requests == 1
    assert lms.assertions[0]["aud"] == f"{ISS}/token" and lms.assertions[0]["exp"] - lms.assertions[0]["iat"] == 300
    # The LMS forgets the token: one 401 drops it and the call is retried with a new one.
    lms.tokens.pop(t1)
    r = asyncio.run(svc.request(full, [services.SCOPE_NRPS], "GET", NRPS))
    assert r.status_code == 200 and svc.token_requests == 2
    # A registration can name a different assertion audience.
    claims = jwt.decode(svc.client_assertion({**full, "auth_audience": "https://moodle/aud"}),
                        options={"verify_signature": False})
    assert claims["aud"] == "https://moodle/aud"
    lms.refuse_token = True
    with pytest.raises(services.ServiceError, match="refused a service token"):
        asyncio.run(svc.token(full, [services.SCOPE_SCORE]))
    tool_keys.set_tool_keys([])
    with pytest.raises(services.ServiceError, match="No LTI tool key"):
        svc.client_assertion(full)


def test_next_link_parsing():
    r = httpx.Response(200, headers={"Link": f'<{NRPS}?p=0>; rel="prev", <{NRPS}?p=2>; rel="next"'})
    assert services.next_link(r) == f"{NRPS}?p=2"
    assert services.next_link(httpx.Response(200)) is None


# ---------------------------------------------------------------------------
# Deep Linking
# ---------------------------------------------------------------------------

def dl_settings(**over):
    return {DL + "deep_linking_settings": {
        "deep_link_return_url": f"{ISS}/deeplink/return", "accept_types": ["ltiResourceLink"],
        "accept_presentation_document_targets": ["iframe", "window"], "accept_multiple": True,
        "data": "opaque-123", **over}, C + "message_type": "LtiDeepLinkingRequest"}


def test_deep_linking_returns_signed_content_items(client, platform, reg, lms, course, fdb):
    fdb.seed(f"courses/{CH}/assignments/draft", {"assignment_id": "draft", "status": "draft"})
    r, _, _ = launch(client, platform, roles=[INSTRUCTOR], sub="prof-1", email="prof@iisc.ac.in", **dl_settings())
    assert r.status_code == 200 and "Kinematics" in r.text and "10 points" in r.text and "draft" not in r.text
    ticket = r.text.split('name="ticket" value="')[1].split('"')[0]
    r = client.post("/v2/lti/deep-link", data={"ticket": ticket, "assignment_id": AID})
    assert r.status_code == 200 and f'action="{ISS}/deeplink/return"' in r.text
    token = r.text.split('name="JWT" value="')[1].split('"')[0]
    claims = jwt.decode(token, rsa_key("tool").public_key(), algorithms=["RS256"], audience=ISS)
    header = jwt.get_unverified_header(token)
    assert header["kid"] == tool_keys.signing_key().kid
    assert claims["iss"] == CLIENT and claims[C + "message_type"] == "LtiDeepLinkingResponse"
    assert claims[C + "deployment_id"] == DEPLOY and claims[DL + "data"] == "opaque-123" and claims["nonce"]
    [item] = claims[DL + "content_items"]
    assert item["type"] == "ltiResourceLink" and item["url"] == "http://testserver/v2/lti/launch"
    assert item["custom"] == {"assignment_id": AID}
    assert item["lineItem"] == {"scoreMaximum": 10.0, "label": "Kinematics", "resourceId": AID, "tag": "aita"}
    # Cancel returns an empty selection; a draft cannot be smuggled in.
    r = client.post("/v2/lti/deep-link", data={"ticket": ticket, "cancel": "1"})
    token = r.text.split('name="JWT" value="')[1].split('"')[0]
    assert jwt.decode(token, options={"verify_signature": False})[DL + "content_items"] == []
    assert client.post("/v2/lti/deep-link", data={"ticket": ticket, "assignment_id": "draft"}).status_code == 404


def test_deep_linking_needs_an_instructor_and_a_key(client, platform, reg, lms, course):
    r, _, _ = launch(client, platform, sub="s", email="s@iisc.ac.in", **dl_settings())
    assert r.status_code == 403
    r, _, _ = launch(client, platform, roles=[INSTRUCTOR], sub="prof-1", email="prof@iisc.ac.in",
                     **dl_settings(accept_types=["file"]))
    assert r.status_code == 400 and "resource links" in r.text
    tool_keys.set_tool_keys([])
    r, _, _ = launch(client, platform, roles=[INSTRUCTOR], sub="prof-1", email="prof@iisc.ac.in", **dl_settings())
    assert r.status_code == 503


def test_deep_linking_from_an_unmapped_course_sets_it_up_first(client, platform, reg, lms):
    r, _, _ = launch(client, platform, roles=[INSTRUCTOR], sub="prof-1", email="prof@iisc.ac.in", **dl_settings())
    assert "Create a new AI-TA course" in r.text
    ticket = r.text.split('name="ticket" value="')[1].split('"')[0]
    r = client.post("/v2/lti/setup", data={"ticket": ticket, "action": "create", "course_id": "cp260",
                                           "term_id": "2026", "course_name": "Robotics"})
    assert r.status_code == 200 and "Add AI-TA assignments" in r.text and "no published assignments" in r.text


# ---------------------------------------------------------------------------
# AGS
# ---------------------------------------------------------------------------

def test_launch_records_the_deep_linked_lineitem(client, platform, reg, lms, course, fdb):
    student(client, platform, "stu-1", "a@iisc.ac.in", **{C + "custom": {"assignment_id": AID},
            lti_launch.AGS_CLAIM: {"lineitems": LINEITEMS, "lineitem": f"{LINEITEMS}/99", "scope": ALL_SCOPES}})
    ctx_key = lti_launch.context_key(ISS, DEPLOY, "course-42")
    assert fdb.docs[("courses", CH, "assignments", AID)]["lti_lineitems"] == {ctx_key: f"{LINEITEMS}/99"}


def test_release_posts_scores_and_withdrawal_clears_them(client, platform, reg, lms, course, fdb):
    a = student(client, platform, "stu-1", "a@iisc.ac.in")
    b = student(client, platform, "stu-2", "b@iisc.ac.in")
    graded(fdb, a, 7.5)
    graded(fdb, b, 9)
    out = release(client)
    assert sorted(out["released"]) == [a, b] and out["lms"]["sent"] == [a, b] and not out["lms"]["failed"]
    # No grade column existed: one was created for the assignment, then used.
    [item] = lms.lineitems
    assert item["resourceId"] == AID and item["scoreMaximum"] == 10.0 and item["label"] == "Kinematics"
    by_user = {body["userId"]: (url, body, ct) for url, body, ct in lms.scores}
    url, body, ct = by_user["stu-1"]
    assert url == f"{LINEITEMS}/1/scores?type_id=7" and ct == ags.SCORE_CT
    assert body["scoreGiven"] == 7.5 and body["scoreMaximum"] == 10.0
    assert body["gradingProgress"] == "FullyGraded" and body["activityProgress"] == "Completed"
    assert body["timestamp"].endswith("Z")
    assert fdb.docs[("courses", CH, "assignments", AID, "submissions", a)]["lms_sync"]["status"] == "sent"
    # Withdraw: scores without scoreGiven.
    lms.scores.clear()
    out = release(client, on=False)
    assert out["lms"]["sent"] == [a, b]
    assert all("scoreGiven" not in body and body["gradingProgress"] == "PendingManual" for _, body, _ in lms.scores)
    assert len(lms.lineitems) == 1                     # the recorded column is reused


def test_an_accepted_regrade_changes_the_lms_score(client, platform, reg, lms, course, fdb):
    a = student(client, platform, "stu-1", "a@iisc.ac.in")
    fdb.seed(f"courses/{CH}/assignments/{AID}/submissions/{a}", {
        "student": a, "attempt": 1, "status": "graded",
        "grade": {"total": 6.0, "max": 10.0, "raw_total": 6.0, "graded_at": "t", "attempt": 1, "released": False,
                  "questions": {"q1": {"marks": 6.0, "max": 10.0, "feedback": "Partly.", "model": "m"}}}})
    release(client)
    lms.scores.clear()
    r = client.post(f"/v2/courses/{CH}/assignments/{AID}/regrade-requests", headers=bearer(a),
                    json={"question_id": "q1", "reason": "Part (b) is answered on the next page."})
    assert r.status_code == 201, r.text
    # Accepted by a TA: the LMS keeps the released score until the next release.
    d = client.post(f"/v2/courses/{CH}/regrade-requests/{r.json()['id']}", headers=bearer("prof@iisc.ac.in"),
                    json={"decision": "accept", "marks": 8})
    assert d.status_code == 200, d.text
    assert lms.scores == []
    out = release(client)
    assert out["released"] == [a] and out["lms"]["sent"] == [a]
    [(_, body, _)] = lms.scores
    assert body["scoreGiven"] == 8.0 and body["gradingProgress"] == "FullyGraded"


def test_score_refused_as_not_newer_is_resent_after_a_second(client, platform, reg, lms, course, fdb,
                                                               monkeypatch):
    # Moodle keeps score timestamps to the second: a withdrawal right after the
    # release is refused with 409 until the clock moves on.
    lms.strict_timestamps = True
    clock = {"now": dt.datetime(2026, 12, 7, 2, 28, 38, 500000, tzinfo=dt.UTC)}
    monkeypatch.setattr(ags, "utcnow", lambda: clock["now"])

    async def sleep(s):
        clock["now"] += dt.timedelta(seconds=s)
    monkeypatch.setattr(ags, "_sleep", sleep)
    a = student(client, platform, "stu-1", "a@iisc.ac.in")
    graded(fdb, a, 7.5)
    assert release(client)["lms"]["sent"] == [a]
    clock["now"] += dt.timedelta(milliseconds=300)       # same second: 409, then +1.1 s
    out = release(client, on=False)["lms"]
    assert out["sent"] == [a] and not out["failed"]
    assert [b["gradingProgress"] for _, b, _ in lms.scores] == ["FullyGraded", "PendingManual"]
    assert lms.scores[1][1]["timestamp"] == "2026-12-07T02:28:39.900Z"


def test_existing_lms_column_is_found_not_duplicated(client, platform, reg, lms, course, fdb):
    lms.lineitems.append({"id": f"{LINEITEMS}/55", "resourceId": AID, "scoreMaximum": 10, "label": "x"})
    a = student(client, platform, "stu-1", "a@iisc.ac.in")
    graded(fdb, a, 5)
    release(client)
    assert len(lms.lineitems) == 1 and lms.scores[0][0] == f"{LINEITEMS}/55/scores"


def test_skipped_and_failed_scores_then_resync(client, platform, reg, lms, course, fdb):
    from tests.v2.fake_firestore import FieldFilter, Increment
    from v2.store import Store
    a = student(client, platform, "stu-1", "a@iisc.ac.in")
    b = student(client, platform, "stu-2", "b@iisc.ac.in")
    asyncio.run(Store(fdb, field_filter=FieldFilter, increment=Increment).set_member(
        CH, "manual@x.org", "student", "active", "manual"))
    for e in (a, b, "manual@x.org"):
        graded(fdb, e, 6)
    lms.fail_scores_for = {"stu-2"}
    out = release(client)["lms"]
    assert out["sent"] == [a] and out["failed"][0]["student"] == b and "422" in out["failed"][0]["error"]
    assert out["skipped"] == [{"student": "manual@x.org", "reason": "no LMS account"}]
    assert fdb.docs[("courses", CH, "assignments", AID, "submissions", b)]["lms_sync"]["status"] == "failed"
    lms.fail_scores_for = set()
    lms.scores.clear()
    r = client.post(f"/v2/courses/{CH}/assignments/{AID}/grades/lms-sync", headers=bearer("prof@iisc.ac.in"))
    assert r.json()["sent"] == [b] and [body["userId"] for _, body, _ in lms.scores] == ["stu-2"]
    assert client.post(f"/v2/courses/{CH}/assignments/{AID}/grades/lms-sync",
                       headers=bearer(b)).status_code == 403


def test_no_lineitem_scope_is_reported(client, platform, reg, lms, fdb):
    setup_course(client, platform, **{lti_launch.AGS_CLAIM: {"lineitems": LINEITEMS,
                                                             "scope": [services.SCOPE_SCORE]}})
    fdb.seed(f"courses/{CH}/assignments/{AID}", {"assignment_id": AID, "status": "published",
                                                 "assignment": {"total_points": 10}})
    a = student(client, platform, "stu-1", "a@iisc.ac.in", **{lti_launch.AGS_CLAIM: {
        "lineitems": LINEITEMS, "scope": [services.SCOPE_SCORE]}})
    graded(fdb, a, 6)
    out = release(client)["lms"]
    assert out["skipped"][0]["reason"] == "no grade column in that LMS course"
    assert "deep linking" in next(iter(out["contexts"].values()))


def test_scores_url():
    assert ags.scores_url(f"{LINEITEMS}/3?type_id=1") == f"{LINEITEMS}/3/scores?type_id=1"
    assert ags.scores_url(f"{LINEITEMS}/3/") == f"{LINEITEMS}/3/scores"


# ---------------------------------------------------------------------------
# NRPS
# ---------------------------------------------------------------------------

def member(sub, email, roles=(LEARNER,), status="Active", name="N"):
    return {"user_id": sub, "email": email, "roles": list(roles), "status": status, "name": name}


def sync(client):
    r = client.post(f"/v2/courses/{CH}/lti/roster-sync", headers=bearer("prof@iisc.ac.in"))
    assert r.status_code == 200, r.text
    return r.json()


def test_roster_sync_pages_roles_and_removals(client, platform, reg, lms, course, fdb):
    from tests.v2.fake_firestore import FieldFilter, Increment
    from v2.store import Store
    st = Store(fdb, field_filter=FieldFilter, increment=Increment)
    asyncio.run(st.set_member(CH, "guest@x.org", "student", "active", "manual"))
    lms.roster_pages = [
        [member("prof-1", "prof@iisc.ac.in", [INSTRUCTOR]), member("s1", "s1@iisc.ac.in"),
         member("s2", "s2@gmail.com")],
        [member("ta1", "ta1@iisc.ac.in", [INSTRUCTOR, TA_SUB]), member("gone", "gone@iisc.ac.in", status="Inactive"),
         member("dean", "dean@iisc.ac.in", ["http://purl.imsglobal.org/vocab/lis/v2/institution/person#Administrator"])],
    ]
    out = sync(client)
    synthetic = fdb.docs[("lti_users", lti_launch.user_key(ISS, "s2"))]["email"]
    assert out["added"] == sorted(["s1@iisc.ac.in", synthetic, "ta1@iisc.ac.in"])
    assert out["unchanged"] == ["prof@iisc.ac.in"] and out["ignored"] == 2 and out["removed"] == []
    assert fdb.docs[("courses", CH, "members", "ta1@iisc.ac.in")]["role"] == "ta"
    assert fdb.docs[("courses", CH, "members", "s1@iisc.ac.in")]["lti_sub"] == "s1"
    assert ("GET", f"{NRPS}?page=2") in lms.requests
    # s1 leaves the LMS course: removed (by the LMS); the manual guest stays.
    lms.roster_pages[0].remove(member("s1", "s1@iisc.ac.in"))
    out = sync(client)
    assert out["removed"] == ["s1@iisc.ac.in"]
    m = fdb.docs[("courses", CH, "members", "s1@iisc.ac.in")]
    assert m["status"] == "removed" and m["removed_by"] == "lms"
    assert fdb.docs[("courses", CH, "members", "guest@x.org")]["status"] == "active"
    # s1 re-enrols: back. Staff then remove them: the LMS cannot undo that.
    lms.roster_pages[0].append(member("s1", "s1@iisc.ac.in"))
    assert "s1@iisc.ac.in" in sync(client)["updated"]
    assert fdb.docs[("courses", CH, "members", "s1@iisc.ac.in")]["status"] == "active"
    r = client.put(f"/v2/courses/{CH}/members/s1@iisc.ac.in", headers=bearer("prof@iisc.ac.in"),
                   json={"role": "student", "status": "removed"})
    assert r.status_code == 200
    sync(client)
    assert fdb.docs[("courses", CH, "members", "s1@iisc.ac.in")]["status"] == "removed"


def test_roster_sync_errors_skip_removals(client, platform, reg, lms, course, fdb):
    student(client, platform, "stu-1", "a@iisc.ac.in")
    lms.refuse_token = True
    out = sync(client)
    assert out["removed"] == [] and "refused a service token" in next(iter(out["errors"].values()))
    assert fdb.docs[("courses", CH, "members", "a@iisc.ac.in")]["status"] == "active"
    lms.refuse_token = False
    lms.roster_pages = [[member("x", "x@iisc.ac.in")]] * 2      # a link loop guard: page 2 → page 3 …
    from platform_config import use, with_overrides
    use(with_overrides({"lti": {"nrps_max_pages": 1}}))
    assert "too many pages" in next(iter(sync(client)["errors"].values()))


def test_roster_sync_needs_nrps_and_an_instructor(client, platform, reg, lms, fdb):
    setup_course(client, platform, **{lti_launch.NRPS_CLAIM: None})
    r = client.post(f"/v2/courses/{CH}/lti/roster-sync", headers=bearer("prof@iisc.ac.in"))
    assert r.status_code == 409 and "roster service" in r.json()["detail"]
    assert client.post(f"/v2/courses/{CH}/lti/roster-sync", headers=bearer("x@y.org")).status_code == 403


def test_lti_status_and_check(client, platform, reg, lms, course):
    lms.roster_pages = [[member("s1", "s1@iisc.ac.in")]]
    r = client.get(f"/v2/courses/{CH}/lti", headers=bearer("prof@iisc.ac.in"), params={"check": True}).json()
    assert r["lti_managed"] is True
    [ctx] = r["contexts"]
    assert ctx["roster_service"] and ctx["grade_service"] and ctx["registration_active"]
    assert ctx["check"] == {"nrps": "ok: 1 members on the first page", "ags": "ok: 0 grade columns"}
    assert client.get(f"/v2/courses/{CH}/lti", headers=bearer(ADMIN)).status_code == 200


# ---------------------------------------------------------------------------
# Dates on the grade column (phase 8d)
# ---------------------------------------------------------------------------

def test_dates_reach_the_lms_grade_column(client, platform, reg, lms, course, fdb):
    prof = bearer("prof@iisc.ac.in")
    url = f"/v2/courses/{CH}/assignments/{AID}"
    # Without a grade column yet, a date change has nothing to update.
    r = client.patch(url, headers=prof, json={"open_at": "2027-01-06T09:00:00+05:30"})
    assert r.status_code == 200 and "lms" not in r.json()
    # The column is created with the open date.
    graded(fdb, student(client, platform, "stu-1", "a@iisc.ac.in"), 5)
    release(client)
    [item] = lms.lineitems
    assert item["startDateTime"] == "2027-01-06T03:30:00Z" and "endDateTime" not in item
    # A due date is put on the column; clearing the open date removes it.
    r = client.patch(url, headers=prof, json={"due_at": "2027-01-20T23:59:00+05:30", "open_at": None})
    assert r.json()["lms"] == {"dates": {next(iter(fdb.docs[("courses", CH, "assignments", AID)]["lti_lineitems"])): "ok"}}
    assert item["endDateTime"] == "2027-01-20T18:29:00Z" and "startDateTime" not in item
    assert item["resourceId"] == AID and item["scoreMaximum"] == 10.0          # the rest is kept


def test_deep_link_carries_dates_and_practice_has_no_column(client, platform, reg, lms, course, fdb):
    client.patch(f"/v2/courses/{CH}/assignments/{AID}", headers=bearer("prof@iisc.ac.in"),
                 json={"due_at": "2027-01-20T18:29:00Z", "kind": "practice"})
    r, _, _ = launch(client, platform, roles=[INSTRUCTOR], sub="prof-1", email="prof@iisc.ac.in", **dl_settings())
    ticket = r.text.split('name="ticket" value="')[1].split('"')[0]
    r = client.post("/v2/lti/deep-link", data={"ticket": ticket, "assignment_id": AID})
    token = r.text.split('name="JWT" value="')[1].split('"')[0]
    [item] = jwt.decode(token, options={"verify_signature": False})[DL + "content_items"]
    assert item["submission"] == {"endDateTime": "2027-01-20T18:29:00Z"} and "lineItem" not in item


def test_staff_test_submissions_never_reach_the_lms(client, platform, reg, lms, course, fdb):
    # The instructor came in from the LMS too, so they have an LMS account; their
    # own try of the assignment is still never released or sent.
    a = student(client, platform, "stu-1", "a@iisc.ac.in")
    graded(fdb, a, 6)
    graded(fdb, "prof@iisc.ac.in", 9)
    out = release(client)
    assert out["released"] == [a] and out["lms"]["sent"] == [a]
    r = client.post(f"/v2/courses/{CH}/assignments/{AID}/grades/lms-sync?all=true", headers=bearer("prof@iisc.ac.in"))
    assert {"student": "prof@iisc.ac.in", "reason": "staff test submission"} in r.json()["skipped"]
    assert [body["userId"] for _, body, _ in lms.scores] == ["stu-1", "stu-1"]
