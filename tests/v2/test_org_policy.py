"""Institution policies and the org admin's endpoints (console step 3)."""

import pytest

from tests.v2.conftest import ADMIN, bearer
from tests.v2.test_assignments import NBGRADER

OA, PROF, OTHER = "head@iisc.ac.in", "prof@iisc.ac.in", "someone@gmail.com"


@pytest.fixture
def org(client):
    assert client.post("/v2/orgs", json={"org_id": "iisc", "name": "IISc"}, headers=bearer(OA)).status_code == 201
    assert client.patch("/v2/platform/orgs/iisc", json={"status": "active"}, headers=bearer(ADMIN)).status_code == 200
    client.put(f"/v2/orgs/iisc/members/{PROF}", json={"role": "instructor", "status": "active"}, headers=bearer(OA))
    return "iisc"


def put_policies(client, body, who=OA):
    return client.put("/v2/orgs/iisc/policies", json=body, headers=bearer(who))


def new_course(client, cid="CP260", **extra):
    r = client.post("/v2/orgs/iisc/courses", headers=bearer(PROF, "Prof"),
                    json={"term_id": "2027-jan", "course_id": cid, "course_name": "Perception", **extra})
    assert r.status_code == 201, r.text
    return r.json()


def test_defaults_and_who_may_change_them(client, org):
    p = client.get("/v2/orgs/iisc", headers=bearer(PROF)).json()["policies"]
    assert p == {"course_defaults": {"enrollment_mode": "approval", "isactive_tutor": True},
                 "allow_student_agents": True, "media_limits": None, "email_domains": []}
    assert put_policies(client, {"allow_student_agents": False}, who=PROF).status_code == 403
    assert put_policies(client, {"allow_student_agents": False}, who=ADMIN).status_code == 200


def test_email_domains_are_cleaned_and_checked(client, org):
    r = put_policies(client, {"email_domains": ["IISc.ac.in", "@iisc.ac.in", " ece.iisc.ac.in "]})
    assert r.json()["email_domains"] == ["iisc.ac.in", "ece.iisc.ac.in"]
    assert put_policies(client, {"email_domains": ["not a domain"]}).status_code == 422


def test_new_courses_start_with_the_org_defaults(client, org):
    put_policies(client, {"course_defaults": {"enrollment_mode": "open", "isactive_tutor": False}})
    c = new_course(client)
    assert (c["enrollment_mode"], c["isactive_tutor"]) == ("open", False)
    # A choice made when creating the course wins over the default.
    c2 = new_course(client, cid="CP261", enrollment_mode="approval")
    assert c2["enrollment_mode"] == "approval"


def test_media_limits_may_only_be_lowered(client, org):
    ch = new_course(client)["course_handle"]
    before = client.get(f"/v2/courses/{ch}/media-limits", headers=bearer(PROF)).json()["limits"]
    lower = before["video"]["max_mb"] / 2
    assert put_policies(client, {"media_limits": {"video": {"max_mb": lower}}}).status_code == 200
    assert client.get(f"/v2/courses/{ch}/media-limits", headers=bearer(PROF)).json()["limits"]["video"]["max_mb"] == lower

    r = put_policies(client, {"media_limits": {"video": {"max_mb": before["video"]["max_mb"] * 2}}})
    assert r.status_code == 422 and "video.max_mb" in r.json()["detail"]
    r = put_policies(client, {"media_limits": {"image": {"types": ["image/png", "image/bmp"]}}})
    assert r.status_code == 422 and "image/bmp" in r.json()["detail"]
    assert put_policies(client, {"media_limits": {"video": {"max_mb": -1}}}).status_code == 422
    assert put_policies(client, {"media_limits": {"image": {"types": ["image/png"]}}}).status_code == 200


def test_students_own_agents_can_be_forbidden(client, org):
    ch = new_course(client)["course_handle"]
    put_policies(client, {"allow_student_agents": False})
    up = lambda aid, **kw: client.post(f"/v2/courses/{ch}/assignments", headers=bearer(PROF),  # noqa: E731
                                        json={"assignment_id": aid, "notebook": NBGRADER, **kw})
    r = up("hw1", allow_agents=True)
    assert r.status_code == 403 and "own AI agents" in r.json()["detail"]
    assert up("hw1").status_code == 201
    assert client.patch(f"/v2/courses/{ch}/assignments/hw1", json={"allow_agents": True},
                        headers=bearer(PROF)).status_code == 403
    put_policies(client, {"allow_student_agents": True})
    assert client.patch(f"/v2/courses/{ch}/assignments/hw1", json={"allow_agents": True},
                        headers=bearer(PROF)).status_code == 200


def test_org_courses_and_public_name(client, org):
    new_course(client)
    courses = client.get("/v2/orgs/iisc/courses", headers=bearer(OA)).json()["courses"]
    assert [(c["course_name"], c["instructor_email"]) for c in courses] == [("Perception", PROF)]
    assert client.get("/v2/orgs/iisc/courses", headers=bearer(PROF)).status_code == 403
    assert client.get("/v2/orgs/iisc/public", headers=bearer(OTHER)).json() == {
        "org_id": "iisc", "name": "IISc", "status": "active"}
    assert client.get("/v2/orgs/nope/public", headers=bearer(OTHER)).status_code == 404
