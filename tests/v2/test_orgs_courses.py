"""Onboarding (orgs), course creation, enrollment and membership management."""

import pytest

from tests.v2.conftest import ADMIN, bearer
from v2 import bridge

PROF = "prof@iisc.ac.in"
OA = "head@iisc.ac.in"


@pytest.fixture
def org(client):
    """An active org 'iisc' with OA as org_admin and PROF as approved instructor."""
    assert client.post("/v2/orgs", json={"org_id": "iisc", "name": "IISc"}, headers=bearer(OA)).status_code == 201
    assert client.patch("/v2/platform/orgs/iisc", json={"status": "active"}, headers=bearer(ADMIN)).status_code == 200
    assert client.post("/v2/orgs/iisc/join", headers=bearer(PROF)).json()["status"] == "pending"
    r = client.put(f"/v2/orgs/iisc/members/{PROF}", json={"role": "instructor", "status": "active"}, headers=bearer(OA))
    assert r.status_code == 200, r.text
    return "iisc"


@pytest.fixture
def course(client, org):
    r = client.post(f"/v2/orgs/{org}/courses", headers=bearer(PROF, "Prof"),
                    json={"term_id": "2026-Jan", "course_id": "CP260", "course_name": "Robotics"})
    assert r.status_code == 201, r.text
    return r.json()["course_handle"]


# ---------------------------------------------------------------------------
# Orgs
# ---------------------------------------------------------------------------

def test_org_onboarding_gates(client):
    client.post("/v2/orgs", json={"org_id": "iisc", "name": "IISc"}, headers=bearer(OA))
    # Pending org: its admin cannot act yet.
    r = client.get("/v2/orgs/iisc/members", headers=bearer(OA))
    assert r.status_code == 403 and "awaiting approval" in r.json()["detail"]
    # Only platform admins can list/approve orgs.
    assert client.get("/v2/platform/orgs", headers=bearer(OA)).status_code == 403
    assert client.patch("/v2/platform/orgs/iisc", json={"status": "active"}, headers=bearer(OA)).status_code == 403
    assert client.get("/v2/platform/orgs", headers=bearer(ADMIN)).json()["orgs"][0]["status"] == "pending"
    client.patch("/v2/platform/orgs/iisc", json={"status": "active"}, headers=bearer(ADMIN))
    assert client.get("/v2/orgs/iisc/members", headers=bearer(OA)).status_code == 200


def test_org_validation_and_conflict(client):
    assert client.post("/v2/orgs", json={"org_id": "Bad Slug!", "name": "X"}, headers=bearer(OA)).status_code == 422
    client.post("/v2/orgs", json={"org_id": "iisc", "name": "IISc"}, headers=bearer(OA))
    assert client.post("/v2/orgs", json={"org_id": "iisc", "name": "Again"}, headers=bearer(PROF)).status_code == 409


def test_admin_created_org_is_active(client):
    assert client.post("/v2/orgs", json={"org_id": "x1", "name": "Org X"}, headers=bearer(ADMIN)).json()["status"] == "active"


def test_pending_instructor_cannot_create_course(client, org):
    client.post(f"/v2/orgs/{org}/join", headers=bearer("new@iisc.ac.in"))
    r = client.post(f"/v2/orgs/{org}/courses", headers=bearer("new@iisc.ac.in"),
                    json={"term_id": "t", "course_id": "c", "course_name": "C"})
    assert r.status_code == 403


def test_org_admin_cannot_change_own_role(client, org):
    r = client.put(f"/v2/orgs/{org}/members/{OA}", json={"role": "instructor"}, headers=bearer(OA))
    assert r.status_code == 400


def test_platform_admin_grant(client, fdb):
    r = client.post("/v2/platform/admins", json={"email": "ops@x.in"}, headers=bearer(ADMIN))
    assert r.json()["platform_roles"] == ["platform_admin"]
    assert client.get("/v2/platform/orgs", headers=bearer("ops@x.in")).status_code == 200
    assert client.post("/v2/platform/admins", json={"email": "ops@x.in", "grant": False},
                       headers=bearer("ops@x.in")).status_code == 400  # no self-revoke


# ---------------------------------------------------------------------------
# Courses
# ---------------------------------------------------------------------------

def test_course_creation(client, course, fdb):
    assert course == "iisc2026-jancp260"  # v1 make_course_handle drops the separators
    doc = fdb.dump("courses", course)
    assert doc["instructor_gmail"] == PROF and doc["enrollment_mode"] == "approval" and doc["org_id"] == "iisc"
    assert fdb.dump("courses", course, "members", PROF)["role"] == "instructor"
    r = client.post("/v2/orgs/iisc/courses", headers=bearer(PROF),
                    json={"term_id": "2026-Jan", "course_id": "CP260", "course_name": "Dup"})
    assert r.status_code == 409


def test_course_cached_for_v1(client, org, monkeypatch):
    cache = {}
    monkeypatch.setattr(bridge, "v1_course_cache", cache)
    ch = client.post(f"/v2/orgs/{org}/courses", headers=bearer(PROF),
                     json={"term_id": "t1", "course_id": "c1", "course_name": "C1"}).json()["course_handle"]
    assert cache[ch]["isactive_tutor"] is True and cache[ch]["instructor_gmail"] == PROF


def test_get_and_update_course(client, course):
    assert client.get(f"/v2/courses/{course}", headers=bearer("stranger@x.in")).status_code == 403
    r = client.patch(f"/v2/courses/{course}", json={"enrollment_mode": "open", "course_topics": "kinematics"},
                     headers=bearer(PROF))
    assert r.status_code == 200 and r.json()["enrollment_mode"] == "open"
    assert client.get(f"/v2/courses/{course}", headers=bearer(PROF)).json()["your_role"] == "instructor"


# ---------------------------------------------------------------------------
# Enrollment and members
# ---------------------------------------------------------------------------

def test_approval_mode_enrollment(client, course):
    s = "stud@iisc.ac.in"
    assert client.post(f"/v2/courses/{course}/enroll", headers=bearer(s)).json() == {"role": "student", "status": "pending"}
    assert client.get(f"/v2/courses/{course}", headers=bearer(s)).status_code == 403
    pending = client.get(f"/v2/courses/{course}/members", params={"status": "pending"}, headers=bearer(PROF)).json()
    assert [m["email"] for m in pending["members"]] == [s]
    client.put(f"/v2/courses/{course}/members/{s}", json={"role": "student", "status": "active"}, headers=bearer(PROF))
    assert client.get(f"/v2/courses/{course}", headers=bearer(s)).json()["your_role"] == "student"


def test_open_and_lti_modes(client, course):
    client.patch(f"/v2/courses/{course}", json={"enrollment_mode": "open"}, headers=bearer(PROF))
    assert client.post(f"/v2/courses/{course}/enroll", headers=bearer("a@x.in")).json()["status"] == "active"
    client.patch(f"/v2/courses/{course}", json={"enrollment_mode": "lti"}, headers=bearer(PROF))
    r = client.post(f"/v2/courses/{course}/enroll", headers=bearer("b@x.in"))
    assert r.status_code == 403 and "LMS" in r.json()["detail"]


def test_removed_cannot_reenroll(client, course):
    client.patch(f"/v2/courses/{course}", json={"enrollment_mode": "open"}, headers=bearer(PROF))
    client.post(f"/v2/courses/{course}/enroll", headers=bearer("a@x.in"))
    assert client.delete(f"/v2/courses/{course}/members/a@x.in", headers=bearer(PROF)).json()["status"] == "removed"
    assert client.post(f"/v2/courses/{course}/enroll", headers=bearer("a@x.in")).status_code == 403


def test_v1_course_defaults_open_and_legacy_removal(client, fdb):
    fdb.seed("courses/old-course", {"course_name": "Old", "instructor_gmail": PROF})
    fdb.seed("courses/old-course/Students/legacy@x.in", {"name": "L"})
    assert client.post("/v2/courses/old-course/enroll", headers=bearer("new@x.in")).json()["status"] == "active"
    assert client.get("/v2/courses/old-course", headers=bearer("legacy@x.in")).status_code == 200
    client.delete("/v2/courses/old-course/members/legacy@x.in", headers=bearer(PROF))
    assert client.get("/v2/courses/old-course", headers=bearer("legacy@x.in")).status_code == 403


def test_staff_permissions(client, course):
    client.put(f"/v2/courses/{course}/members/ta@x.in", json={"role": "ta"}, headers=bearer(PROF))
    assert client.get(f"/v2/courses/{course}/members", headers=bearer("ta@x.in")).status_code == 200
    r = client.put(f"/v2/courses/{course}/members/s@x.in", json={"role": "student"}, headers=bearer("ta@x.in"))
    assert r.status_code == 403
    assert client.delete(f"/v2/courses/{course}/members/{PROF}", headers=bearer(PROF)).status_code == 400
    assert client.put(f"/v2/courses/{course}/members/{PROF}", json={"role": "student"}, headers=bearer(ADMIN)).status_code == 200


def test_roster_import(client, course, fdb):
    csv = "Name,Email,Roll No\nAlice,Alice@X.in,1\nBob,bob@x.in,2\nNoEmail,,3\nCarl,not-an-email,4\n"
    r = client.post(f"/v2/courses/{course}/members/import", json={"csv": csv}, headers=bearer(PROF))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["added"] == ["alice@x.in", "bob@x.in"]
    assert len(body["skipped"]) == 2
    assert fdb.dump("courses", course, "members", "alice@x.in")["roll_no"] == "1"
    again = client.post(f"/v2/courses/{course}/members/import", json={"csv": csv}, headers=bearer(PROF)).json()
    assert again["added"] == [] and again["unchanged"] == ["alice@x.in", "bob@x.in"]
