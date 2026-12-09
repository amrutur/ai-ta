"""What the student pages of the console need (console step 5): a connect key
from the browser session, and assignments with the student's own submission."""

from tests.v2.conftest import bearer, login
from tests.v2.test_submissions import grade, submit
from tests.v2.test_threads import AID, CH, PROF, STUD, STUD2
from tests.v2.test_threads import setup as _setup  # noqa: F401  (autouse fixture: course + assignment)

CONSOLE = {"X-AITA-Console": "1"}


def assignments(client, who=STUD):
    return {a["assignment_id"]: a for a in
            client.get(f"/v2/courses/{CH}/assignments", headers=bearer(who)).json()["assignments"]}


def test_connect_key_from_the_console_signs_in_a_notebook(client):
    login(client, STUD, "Stu Dent")
    assert client.post("/v2/me/connect-key").status_code == 403          # CSRF guard: console header needed
    r = client.post("/v2/me/connect-key", headers=CONSOLE)
    assert r.status_code == 200 and r.json()["expires_in"] > 0
    key = r.json()["key"]

    tok = client.post("/v2/auth/token", data={"device_code": key})
    assert tok.status_code == 200 and tok.json()["email"] == STUD
    assert client.post("/v2/auth/token", data={"device_code": key}).status_code == 400   # once only


def test_a_notebook_token_cannot_mint_connect_keys(client):
    r = client.post("/v2/me/connect-key", headers=bearer(STUD))
    assert r.status_code == 403 and "console" in r.json()["detail"]


def test_assignment_list_carries_my_submission_and_released_grade(client, llm):
    assert assignments(client)[AID]["my_submission"] is None
    assert "my_submission" not in assignments(client, PROF)[AID]

    submit(client)
    mine = assignments(client)[AID]["my_submission"]
    assert mine["attempt"] == 1 and mine["status"] == "submitted" and "grade" not in mine

    grade(client)
    mine = assignments(client)[AID]["my_submission"]
    assert mine["status"] == "submitted" and "grade" not in mine   # graded, not released: hidden
    client.post(f"/v2/courses/{CH}/assignments/{AID}/grades/release", headers=bearer(PROF), json={"release": True})
    g = assignments(client)[AID]["my_submission"]["grade"]
    assert (g["total"], g["max"]) == (1.5, 5) and g["questions"]["jac"]["feedback"] == "No answer submitted."
    assert "rubric" not in str(g) and assignments(client, STUD2)[AID]["my_submission"] is None


def test_closed_assignments_stay_visible_to_students_drafts_do_not(client):
    client.patch(f"/v2/courses/{CH}/assignments/{AID}", headers=bearer(PROF), json={"status": "closed"})
    assert assignments(client)[AID]["status"] == "closed"
    assert client.get(f"/v2/courses/{CH}/assignments/{AID}", headers=bearer(STUD)).status_code == 200
    client.patch(f"/v2/courses/{CH}/assignments/{AID}", headers=bearer(PROF), json={"status": "draft"})
    assert AID not in assignments(client)
    assert client.get(f"/v2/courses/{CH}/assignments/{AID}", headers=bearer(STUD)).status_code == 404
