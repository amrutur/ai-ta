"""Grade review and regrades (phase 8b): staff changes beside the AI grade,
reruns, bulk accept, release snapshots, and student regrade requests."""

from tests.v2.conftest import bearer, ndjson
from tests.v2.test_submissions import grade, submit
from tests.v2.test_threads import AID, CH, PROF, STUD, STUD2, TA, notebook
from tests.v2.test_threads import setup as _setup  # noqa: F401  (autouse fixture: course + assignment)

A = f"/v2/courses/{CH}/assignments/{AID}"


def mark(client, qid, who=TA, student=STUD, **body):
    return client.put(f"{A}/submissions/{student}/grade/questions/{qid}", headers=bearer(who), json=body)


def release(client, on=True):
    r = client.post(f"{A}/grades/release", headers=bearer(PROF), json={"release": on})
    assert r.status_code == 200, r.text
    return r.json()


def mine(client, who=STUD):
    return client.get(f"{A}/submissions/me", headers=bearer(who)).json()


def ask(client, qid="dof", who=STUD, reason="I listed all six degrees of freedom."):
    return client.post(f"{A}/regrade-requests", headers=bearer(who), json={"question_id": qid, "reason": reason})


def staff_view(client, student=STUD):
    return client.get(f"{A}/submissions/{student}", headers=bearer(TA)).json()


def test_a_staff_change_sits_beside_the_ai_grade_and_survives_a_rerun(client, llm, fdb):
    submit(client)
    ndjson(grade(client))
    assert mark(client, "dof", who=STUD, marks=2).status_code == 403
    assert mark(client, "dof", marks=9).status_code == 422          # out of 2
    assert mark(client, "nope", marks=1).status_code == 422
    r = mark(client, "dof", marks=2, feedback="All six named.", reason="The grader missed the rotations.")
    assert r.status_code == 200, r.text
    g = r.json()["grade"]
    q = g["questions"]["dof"]
    assert (q["marks"], q["feedback"], q["ai"]["marks"], q["override"]["by"]) == (2, "All six named.", 1.5, TA)
    assert g["total"] == 2 and r.json()["grade_review"] == "changed"
    v1 = fdb.dump("courses", CH, "Students", STUD, "Notebooks", AID)
    assert v1["total_marks"] == 2

    # The audit trail: who, when, old and new.
    [a] = staff_view(client)["audit"]
    assert (a["by"], a["question_id"], a["old"]["marks"], a["new"]["marks"], a["source"], a["reason"]) == \
        (TA, "dof", 1.5, 2, "staff", "The grader missed the rotations.")
    assert a["at"] and [d["type"] for d in fdb.docs.values() if d.get("type") == "grade_change"] == ["grade_change"]

    # A rerun of the grader keeps the change and refreshes the AI result under it.
    llm.grade_reply = "The total marks is 1."
    ndjson(grade(client, regrade=True))
    q = staff_view(client)["grade"]["questions"]["dof"]
    assert (q["marks"], q["ai"]["marks"]) == (2, 1)
    # ... unless told to replace staff changes, which is audited too.
    ndjson(grade(client, regrade=True, replace_overrides=True))
    view = staff_view(client)
    assert view["grade"]["questions"]["dof"]["marks"] == 1 and "override" not in view["grade"]["questions"]["dof"]
    assert [x["source"] for x in view["audit"]] == ["staff", "ai_replaced"]


def test_undo_brings_back_the_ai_grade(client, llm):
    submit(client)
    ndjson(grade(client))
    assert client.delete(f"{A}/submissions/{STUD}/grade/questions/dof", headers=bearer(TA)).status_code == 409
    mark(client, "dof", marks=0, feedback="Wrong.")
    r = client.delete(f"{A}/submissions/{STUD}/grade/questions/dof", headers=bearer(TA))
    assert r.status_code == 200
    q = r.json()["grade"]["questions"]["dof"]
    assert q["marks"] == 1.5 and "total marks" in q["feedback"] and "override" not in q
    assert [x["source"] for x in staff_view(client)["audit"]] == ["staff", "undo"]


def test_regrade_one_answer_of_one_student(client, llm):
    submit(client)
    submit(client, who=STUD2, nb=notebook(dof_answer="Three.", jac_answer="A matrix."))
    ndjson(grade(client))
    llm.generate_calls.clear()
    assert grade(client, students=[STUD2], questions=["nope"]).status_code == 422
    ev = ndjson(grade(client, students=[STUD2], questions=["jac"]))
    assert [g["student"] for g in ev[-1]["graded"]] == [STUD2]
    calls = [c for c in llm.generate_calls if c["role"] == "scoring"]
    assert len(calls) == 1 and "A matrix." in calls[0]["messages"][0].plain_text()
    assert set(staff_view(client, STUD2)["grade"]["questions"]) == {"dof", "jac"}


def test_accept_ai_grades_in_bulk(client, llm):
    submit(client)
    submit(client, who=STUD2, nb=notebook(dof_answer="Three.", jac_answer="A matrix."))
    ndjson(grade(client))
    llm.grade_reply = "no marks here"
    ndjson(grade(client, students=[STUD2], regrade=True))      # STUD2 now has grading errors
    r = client.post(f"{A}/grades/accept", headers=bearer(TA), json={})
    assert r.json() == {"accepted": [STUD], "with_errors": [STUD2]}
    rows = {s["student"]: s for s in client.get(f"{A}/submissions", headers=bearer(TA)).json()["submissions"]}
    assert (rows[STUD]["grade_review"], rows[STUD2]["grade_review"]) == ("reviewed", "ai")
    # Setting the failed question by hand clears its error.
    mark(client, "dof", student=STUD2, marks=1)
    mark(client, "jac", student=STUD2, marks=2)
    assert staff_view(client, STUD2)["grade"]["errors"] == []


def test_students_see_the_released_copy_until_the_next_release(client, llm):
    submit(client)
    ndjson(grade(client))
    release(client)
    mark(client, "dof", marks=2)
    assert mine(client)["grade"]["total"] == 1.5                 # not yet
    rows = client.get(f"{A}/submissions", headers=bearer(TA)).json()["submissions"]
    assert rows[0]["changed_since_release"] is True
    # A rerun of the grader doesn't take the released grade away either.
    ndjson(grade(client, regrade=True))
    assert mine(client)["grade"]["total"] == 1.5
    assert release(client)["released"] == [STUD]
    assert mine(client)["grade"]["total"] == 2
    assert release(client)["released"] == []                      # nothing changed since
    release(client, on=False)
    assert "grade" not in mine(client)


def test_regrade_requests(client, llm, fdb):
    submit(client)
    ndjson(grade(client))
    r = ask(client)
    assert r.status_code == 409 and "released" in r.json()["detail"]     # not before release
    release(client)
    assert ask(client, reason="bad").status_code == 422                  # too short to say why
    assert ask(client, qid="nope").status_code == 422
    assert ask(client, who=TA).status_code == 403                        # staff change marks instead
    assert mine(client)["regrade_limit"] == 1
    r = ask(client)
    assert r.status_code == 201, r.text
    req = r.json()
    assert (req["question_id"], req["status"], req["marks_before"]) == ("dof", "open", 1.5)
    r = ask(client)
    assert r.status_code == 409 and "waiting" in r.json()["detail"]

    # The staff queue; a student can't see it.
    assert client.get(f"/v2/courses/{CH}/regrade-requests", headers=bearer(STUD)).status_code == 403
    [q] = client.get(f"/v2/courses/{CH}/regrade-requests", headers=bearer(TA)).json()["requests"]
    assert q["student"] == STUD and q["reason"] == "I listed all six degrees of freedom."
    rows = client.get(f"{A}/submissions", headers=bearer(TA)).json()["submissions"]
    assert rows[0]["open_regrades"] == 1

    # Decline with a note: the student sees it, and can't ask again on that question.
    d = client.post(f"/v2/courses/{CH}/regrade-requests/{q['id']}", headers=bearer(TA),
                    json={"decision": "decline", "note": "Rotations are not named."})
    assert d.status_code == 200 and d.json()["request"]["status"] == "declined"
    assert client.post(f"/v2/courses/{CH}/regrade-requests/{q['id']}", headers=bearer(TA),
                       json={"decision": "decline"}).status_code == 409      # decided already
    [m] = mine(client)["regrade_requests"]
    assert (m["status"], m["note"]) == ("declined", "Rotations are not named.")
    r = ask(client)
    assert r.status_code == 409 and "already asked" in r.json()["detail"]
    assert client.get(f"/v2/courses/{CH}/regrade-requests", headers=bearer(TA)).json()["requests"] == []

    # The course allows two per question: a second request, accepted with new marks.
    assert client.patch(f"/v2/courses/{CH}", headers=bearer(PROF),
                        json={"regrade_requests_per_question": 2}).json()["regrade_requests_per_question"] == 2
    rid = ask(client, reason="Please look at the rotations again.").json()["id"]
    assert client.post(f"/v2/courses/{CH}/regrade-requests/{rid}", headers=bearer(TA),
                       json={"decision": "accept"}).status_code == 422       # needs marks
    assert client.post(f"/v2/courses/{CH}/regrade-requests/{rid}", headers=bearer(TA),
                       json={"decision": "accept", "marks": 2, "release": True}).status_code == 403  # TAs don't release
    d = client.post(f"/v2/courses/{CH}/regrade-requests/{rid}", headers=bearer(TA),
                    json={"decision": "accept", "marks": 2, "note": "Fair point."}).json()
    assert d["request"]["marks_after"] == 2 and d["changed_since_release"] is True
    assert mine(client)["grade"]["questions"]["dof"]["marks"] == 1.5       # until the instructor releases
    release(client)
    assert mine(client)["grade"]["questions"]["dof"]["marks"] == 2
    audit = staff_view(client)["audit"]
    assert [(x["source"], x["request_id"]) for x in audit] == [("regrade_request", rid)]
    kinds = [d["type"] for d in fdb.docs.values() if d.get("type", "").startswith("regrade")]
    assert kinds.count("regrade_request") == 2 and kinds.count("regrade_decision") == 2

    # Turned off for the course.
    client.patch(f"/v2/courses/{CH}", headers=bearer(PROF), json={"regrade_requests_per_question": 0})
    r = ask(client, qid="jac", reason="The matrix is the Jacobian.")
    assert r.status_code == 403 and "turned off" in r.json()["detail"]


def test_instructor_accepts_and_releases_at_once(client, llm):
    submit(client)
    ndjson(grade(client))
    release(client)
    rid = ask(client).json()["id"]
    d = client.post(f"/v2/courses/{CH}/regrade-requests/{rid}", headers=bearer(PROF),
                    json={"decision": "accept", "marks": 2, "feedback": "Six named.", "release": True}).json()
    assert d["changed_since_release"] is False
    g = mine(client)["grade"]
    assert g["total"] == 2 and g["questions"]["dof"]["feedback"] == "Six named."


def test_a_grade_released_before_8b_keeps_what_the_student_saw(client, llm, fdb):
    submit(client)
    ndjson(grade(client))
    path = ("courses", CH, "assignments", AID, "submissions", STUD)
    fdb.docs[path]["grade"].update(released=True, released_at="t")      # no published copy
    fdb.docs[path]["grade"].pop("published", None)
    assert mine(client)["grade"]["total"] == 1.5
    mark(client, "dof", marks=2)
    assert mine(client)["grade"]["total"] == 1.5 and staff_view(client)["changed_since_release"]
