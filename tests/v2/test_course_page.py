"""Course join links, the course page content and announcements (console step 4)."""

import pytest

from tests.v2.conftest import bearer
from tests.v2.test_org_policy import PROF, new_course, org  # noqa: F401  (fixture)

STU, STU2, TA = "stu@iisc.ac.in", "stu2@iisc.ac.in", "ta@iisc.ac.in"


@pytest.fixture
def ch(client, org):  # noqa: F811
    ch = new_course(client)["course_handle"]
    assert client.put(f"/v2/courses/{ch}/members/{TA}", json={"role": "ta"}, headers=bearer(PROF)).status_code == 200
    return ch


def link(client, ch, who=PROF, **body):
    return client.post(f"/v2/courses/{ch}/join-link", json=body, headers=bearer(who))


def test_join_link_lifecycle(client, ch):
    # Before a link exists, enrolling by handle works as before.
    assert client.post(f"/v2/courses/{ch}/enroll", headers=bearer(STU2)).json()["status"] == "pending"
    assert link(client, ch, who=TA).status_code == 403
    code = link(client, ch).json()["code"]
    assert len(code) >= 12

    info = client.get(f"/v2/join/{code}", headers=bearer(STU)).json()
    assert info["course_name"] == "Perception" and info["institution"] == "IISc"
    assert info["enabled"] and info["your_role"] is None
    # With a link, the handle alone is no longer enough.
    r = client.post(f"/v2/courses/{ch}/enroll", headers=bearer(STU))
    assert r.status_code == 403 and "join link" in r.json()["detail"]
    r = client.post(f"/v2/join/{code}", headers=bearer(STU))
    assert r.json() == {"course_handle": ch, "role": "student", "status": "pending"}
    assert client.get(f"/v2/join/{code}", headers=bearer(STU)).json()["your_status"] == "pending"

    # Turned off: nobody can join, by link or by handle.
    assert link(client, ch, enabled=False).json()["enabled"] is False
    assert client.post(f"/v2/join/{code}", headers=bearer("x@iisc.ac.in")).status_code == 403
    assert client.post(f"/v2/courses/{ch}/enroll", json={"code": code},
                       headers=bearer("x@iisc.ac.in")).status_code == 403
    # Re-issued: the old link stops working, the new one works.
    new = link(client, ch, enabled=True, reissue=True).json()["code"]
    assert new != code
    assert client.get(f"/v2/join/{code}", headers=bearer(STU)).status_code == 404
    assert client.post(f"/v2/join/{new}", headers=bearer("x@iisc.ac.in")).json()["status"] == "pending"
    assert client.get("/v2/join/nonsense", headers=bearer(STU)).status_code == 404


def test_open_course_link_enrols_directly_and_lti_has_none(client, ch):
    client.patch(f"/v2/courses/{ch}", json={"enrollment_mode": "open"}, headers=bearer(PROF))
    code = link(client, ch).json()["code"]
    assert client.post(f"/v2/join/{code}", headers=bearer(STU)).json()["status"] == "active"
    client.patch(f"/v2/courses/{ch}", json={"enrollment_mode": "lti"}, headers=bearer(PROF))
    assert link(client, ch).status_code == 409
    assert link(client, ch, enabled=False).status_code == 200


def test_staff_see_the_code_students_do_not(client, ch):
    code = link(client, ch).json()["code"]
    client.post(f"/v2/join/{code}", headers=bearer(STU))
    client.put(f"/v2/courses/{ch}/members/{STU}", json={"role": "student"}, headers=bearer(PROF))
    assert client.get(f"/v2/courses/{ch}", headers=bearer(TA)).json()["join"]["code"] == code
    student_view = client.get(f"/v2/courses/{ch}", headers=bearer(STU)).json()
    assert "join" not in student_view and student_view["your_role"] == "student"


def test_description_and_links(client, ch):
    body = {"description": "# Perception\nLabs on **phones**.",
            "links": [{"label": "Syllabus", "url": "https://example.edu/cp260"},
                      {"label": "Mail the TAs", "url": "mailto:tas@iisc.ac.in"}]}
    r = client.patch(f"/v2/courses/{ch}", json=body, headers=bearer(PROF))
    assert r.status_code == 200 and r.json()["links"][1]["url"] == "mailto:tas@iisc.ac.in"
    client.post(f"/v2/courses/{ch}/enroll", headers=bearer(STU))
    client.put(f"/v2/courses/{ch}/members/{STU}", json={"role": "student"}, headers=bearer(PROF))
    got = client.get(f"/v2/courses/{ch}", headers=bearer(STU)).json()
    assert got["description"].startswith("# Perception") and len(got["links"]) == 2
    for bad in ("javascript:alert(1)", "ftp://x", "/relative"):
        r = client.patch(f"/v2/courses/{ch}", json={"links": [{"label": "x", "url": bad}]}, headers=bearer(PROF))
        assert r.status_code == 422, bad
    assert client.patch(f"/v2/courses/{ch}", json={"description": "x"}, headers=bearer(TA)).status_code == 403
    assert client.patch(f"/v2/courses/{ch}", json={"course_name": " "}, headers=bearer(PROF)).status_code == 422


def test_announcements(client, ch):
    a1 = client.post(f"/v2/courses/{ch}/announcements", json={"text": "Lab 1 is out."}, headers=bearer(PROF, "Prof"))
    assert a1.status_code == 201 and a1.json()["by_name"] == "Prof"
    a2 = client.post(f"/v2/courses/{ch}/announcements", json={"text": "Quiz on Friday."}, headers=bearer(PROF))
    assert client.post(f"/v2/courses/{ch}/announcements", json={"text": "x"}, headers=bearer(TA)).status_code == 403
    items = client.get(f"/v2/courses/{ch}", headers=bearer(TA)).json()["announcements"]
    assert [a["text"] for a in items] == ["Quiz on Friday.", "Lab 1 is out."]       # newest first
    assert client.delete(f"/v2/courses/{ch}/announcements/{a2.json()['id']}", headers=bearer(PROF)).status_code == 200
    assert client.delete(f"/v2/courses/{ch}/announcements/{a2.json()['id']}", headers=bearer(PROF)).status_code == 404
    assert len(client.get(f"/v2/courses/{ch}", headers=bearer(PROF)).json()["announcements"]) == 1
