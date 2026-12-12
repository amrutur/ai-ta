"""Submissions, grading with the scoring prompt, release, v1 mirror, usage."""

from tests.v2.conftest import bearer, ndjson
from tests.v2.test_threads import AID, CH, PROF, STUD, STUD2, TA, notebook
from tests.v2.test_threads import setup as _setup  # noqa: F401  (autouse fixture: course + assignment)


def submit(client, who=STUD, nb=None):
    return client.post(f"/v2/courses/{CH}/assignments/{AID}/submissions", headers=bearer(who),
                       json={"notebook": nb or notebook(dof_answer="Six.", jac_answer=""), "client": "colab"})


def grade(client, who=PROF, **body):
    return client.post(f"/v2/courses/{CH}/assignments/{AID}/grade", headers=bearer(who), json=body)


def test_submit_extracts_answers(client, fdb):
    r = submit(client)
    assert r.status_code == 201, r.text
    assert r.json() == {"attempt": 1, "answered": ["dof"], "blank": ["jac"], "unmatched": [], "late": None,
                        "staff_test": False}
    sub = fdb.dump("courses", CH, "assignments", AID, "submissions", STUD)
    assert sub["responses"]["dof"]["text"] == "Six." and sub["status"] == "submitted"
    assert submit(client).json()["attempt"] == 2
    kinds = [d["type"] for p, d in fdb.docs.items() if p[0] == "interaction_events"]
    assert kinds == ["submission", "submission"]


def test_submit_refusals(client):
    assert submit(client, who="stranger@x.in").status_code == 403
    client.patch(f"/v2/courses/{CH}/assignments/{AID}", headers=bearer(PROF), json={"status": "closed"})
    r = submit(client)
    assert r.status_code == 403 and "closed" in r.json()["detail"]


def test_grade_release_flow(client, llm, fdb):
    submit(client)
    submit(client, who=STUD2, nb=notebook(dof_answer="Three.", jac_answer="A matrix."))
    assert grade(client, who=STUD).status_code == 403

    ev = ndjson(grade(client, who=TA))
    assert ev[-1]["type"] == "done"
    assert {g["student"]: g["total"] for g in ev[-1]["graded"]} == {STUD: 1.5, STUD2: 3.0}

    # Blank answers score 0 without a model call; 3 graded answers -> 3 scorer calls.
    scorer_calls = [c for c in llm.generate_calls if c["role"] == "scoring"]
    assert len(scorer_calls) == 3
    prompt = scorer_calls[0]["messages"][0].plain_text()
    assert "{The scoring rubric is:}(2) Six: three translations" in prompt and "{The student's answer is: }" in prompt
    assert "total marks" in scorer_calls[0]["system"].lower()

    sub = fdb.dump("courses", CH, "assignments", AID, "submissions", STUD)
    assert sub["status"] == "graded" and sub["grade"]["questions"]["jac"]["feedback"] == "No answer submitted."
    v1 = fdb.dump("courses", CH, "Students", STUD, "Notebooks", AID)
    assert v1["total_marks"] == 1.5 and v1["max_marks"] == 5
    assert fdb.dump("courses", CH, "Students", STUD) is None  # no implicit v1 membership created
    usage = [d for p, d in fdb.docs.items() if p[0] == "usage_events"]
    assert [u["purpose"] for u in usage] == ["grading"] * 3

    # Unreleased: the student sees no grade.
    mine = client.get(f"/v2/courses/{CH}/assignments/{AID}/submissions/me", headers=bearer(STUD)).json()
    assert "grade" not in mine and mine["status"] == "submitted"
    assert client.post(f"/v2/courses/{CH}/assignments/{AID}/grades/release", headers=bearer(TA), json={}).status_code == 403
    r = client.post(f"/v2/courses/{CH}/assignments/{AID}/grades/release", headers=bearer(PROF), json={})
    assert sorted(r.json()["released"]) == [STUD2, STUD]
    mine = client.get(f"/v2/courses/{CH}/assignments/{AID}/submissions/me", headers=bearer(STUD)).json()
    assert mine["grade"]["total"] == 1.5 and set(mine["grade"]["questions"]["dof"]) == {"marks", "max", "feedback"}

    listing = client.get(f"/v2/courses/{CH}/assignments/{AID}/submissions", headers=bearer(TA)).json()["submissions"]
    assert [(s["student"], s["released"]) for s in listing] == [(STUD2, True), (STUD, True)]
    assert client.get(f"/v2/courses/{CH}/assignments/{AID}/submissions", headers=bearer(STUD)).status_code == 403
    assert client.get(f"/v2/courses/{CH}/assignments/{AID}/submissions/{STUD2}", headers=bearer(STUD)).status_code == 403


def test_regrade_and_selection(client, llm):
    submit(client)
    grade(client)
    ev = ndjson(grade(client))
    assert ev[-1]["graded"] == [] and ev[-1]["skipped"] == [STUD]
    ev = ndjson(grade(client, students=[STUD, "nobody@x.in"], regrade=True))
    assert [g["student"] for g in ev[-1]["graded"]] == [STUD] and ev[-1]["missing"] == ["nobody@x.in"]


def test_marks_clamped_and_errors_reported(client, llm, fdb):
    submit(client, nb=notebook(dof_answer="Six.", jac_answer="A matrix."))
    llm.grade_reply = "Excellent. The total marks is 99."
    llm.grade_error_for = "Define the manipulator Jacobian"
    ev = ndjson(grade(client))
    (g,) = ev[-1]["graded"]
    assert g["total"] == 2.0 and g["errors"] == ["jac"]  # clamped to the question's 2 points
    sub = fdb.dump("courses", CH, "assignments", AID, "submissions", STUD)
    assert sub["status"] == "grading_error"
    assert "internal error" in sub["grade"]["questions"]["jac"]["error"] and "boom" not in sub["grade"]["questions"]["jac"]["error"]


def test_unparseable_grader_reply_is_an_error(client, llm, fdb):
    submit(client)
    llm.grade_reply = "I cannot decide."
    (g,) = ndjson(grade(client))[-1]["graded"]
    assert g["errors"] == ["dof"]


def test_staff_test_submissions_are_kept_apart(client, llm, fdb):
    """Staff may try an assignment. Their submission is graded and they see the
    grade at once, but it is never accepted in bulk, released or counted."""
    base = f"/v2/courses/{CH}/assignments/{AID}"
    submit(client)
    r = submit(client, who=PROF)
    assert r.status_code == 201 and r.json()["staff_test"] is True
    # One from before the flag existed: recognised by the TA's role.
    submit(client, who=TA)
    fdb.docs[("courses", CH, "assignments", AID, "submissions", TA)].pop("staff_test")

    ev = ndjson(grade(client))
    assert sorted(g["student"] for g in ev[-1]["graded"]) == sorted([STUD, PROF, TA])
    rows = {s["student"]: s for s in client.get(f"{base}/submissions", headers=bearer(TA)).json()["submissions"]}
    assert {e: s["staff_test"] for e, s in rows.items()} == {STUD: False, PROF: True, TA: True}
    assert client.get(f"{base}/submissions/{PROF}", headers=bearer(TA)).json()["staff_test"] is True

    # The instructor sees their own grade before any release, with no regrade requests.
    mine = client.get(f"{base}/submissions/me", headers=bearer(PROF)).json()
    assert mine["staff_test"] and mine["grade"]["total"] == 1.5 and mine["regrade_limit"] == 0
    assert mine["grade"]["released_at"] is None

    assert client.post(f"{base}/grades/accept", headers=bearer(TA), json={}).json()["accepted"] == [STUD]
    assert client.post(f"{base}/grades/release", headers=bearer(PROF), json={}).json()["released"] == [STUD]
    for who in (PROF, TA):
        assert not fdb.dump("courses", CH, "assignments", AID, "submissions", who)["grade"]["released"]
