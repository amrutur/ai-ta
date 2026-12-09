"""Authoring help for instructors (phase 7 step 3): check, preview as a
student, and the AI assistant that drafts cells and reviews rubrics."""

import json

from tests.v2.conftest import bearer
from tests.v2.test_threads import AID, CH, PROF, STUD, TA, notebook
from tests.v2.test_threads import setup as _setup  # noqa: F401  (autouse fixture: course + assignment)

URL = f"/v2/courses/{CH}/authoring"


def md(src, **nbgrader):
    c = {"cell_type": "markdown", "metadata": {}, "source": src}
    if nbgrader:
        c["metadata"]["nbgrader"] = {"schema_version": 3, **nbgrader}
    return c


def legacy():
    return {"nbformat": 4, "nbformat_minor": 5, "metadata": {"aita_author": {"server": "x", "course_handle": CH}},
            "cells": [md("# Kinematics"), md("**Q1 (4)**\nHow many DOF does a rigid body have?"),
                      md("##Ans\n##50% Six. ##50% Three translations, three rotations.")]}


def post(client, path, who=PROF, **body):
    return client.post(f"{URL}/{path}", headers=bearer(who), json=body)


def test_check_reads_the_notebook_without_storing_it(client):
    r = post(client, "check", notebook=notebook(), assignment_id=AID)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["format"] == "nbgrader" and [q["id"] for q in d["questions"]] == ["dof", "jac"]
    assert d["total_points"] == 5 and d["existing"]["version"] == 1 and d["existing"]["kind"] == "lab"
    leg = post(client, "check", notebook=legacy()).json()
    assert leg["format"] == "legacy" and leg["questions"][0]["rubric_components"] == 2 and leg["existing"] is None
    assert leg["total_points"] == 4 and leg["warnings"] == []
    slip = legacy()
    slip["cells"][1] = md("**Q1** (4)\nHow many?")
    w = post(client, "check", notebook=slip).json()
    assert w["total_points"] == 10 and "Write **Q1 (4)**" in w["warnings"][0]
    # No questions, a broken rubric, and who may ask.
    empty = post(client, "check", notebook={"cells": [md("hello")]}).json()
    assert empty["format"] is None and "No questions found" in empty["warnings"][0]
    bad = legacy()
    bad["cells"][2] = md("##Ans\n##30% a ##30% b")
    r = post(client, "check", notebook=bad)
    assert r.status_code == 422 and "add up to 60" in r.json()["detail"]
    assert post(client, "check", who=TA, notebook=legacy()).status_code == 403
    assert post(client, "check", who=STUD, notebook=legacy()).status_code == 403


def test_preview_is_what_students_get(client):
    r = post(client, "preview", notebook=legacy())
    assert r.status_code == 200, r.text
    nb = r.json()["notebook"]
    text = json.dumps(nb)
    assert "Three translations" not in text and "How many DOF" in text      # the solution is gone
    assert "aita_author" not in nb["metadata"] and nb["metadata"]["aita"]["preview"] is True
    assert any((c["metadata"].get("aita") or {}).get("role") == "answer" for c in nb["cells"])


def test_upload_drops_the_instructors_link(client):
    r = client.post(f"/v2/courses/{CH}/assignments", headers=bearer(PROF),
                    json={"assignment_id": "k1", "notebook": legacy(), "publish": True})
    assert r.status_code == 201, r.text
    nb = client.get(f"/v2/courses/{CH}/assignments/k1/notebook", headers=bearer(STUD)).json()
    assert "aita_author" not in nb["metadata"]


def test_draft_new_cells_in_the_notebooks_format(client, llm, fdb):
    llm.grade_reply = json.dumps({"explanation": "Added Q2 on Euler angles.", "cells": [
        {"cell_type": "markdown", "source": "**Q2 (3)**\nWhat is gimbal lock?"},
        {"cell_type": "markdown", "source": "##Ans\n##50% Loss of a DOF. ##50% When two axes align."}]})
    r = post(client, "assist", task="draft", notebook=legacy(), cell_index=2, instruction="A question on Euler angles")
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["format"] == "legacy" and d["insert_at"] == 3 and d["explanation"].startswith("Added Q2")
    assert d["cells"][0] == {"cell_type": "markdown", "metadata": {}, "source": "**Q2 (3)**\nWhat is gimbal lock?"}
    assert d["check"] == {"ok": True, "error": None, "new_questions": [{"id": "2", "points": 3.0}], "warnings": []}
    call = llm.generate_calls[-1]
    assert call["role"] == "instructor" and "##Ans" in call["system"] and "Robotics" in call["system"]
    text = call["messages"][0].plain_text()
    assert "[cell 2: markdown, question 1]  <<< SELECTED" in text and "A question on Euler angles" in text
    assert "aita_author" not in text
    used = [d for p, d in fdb.docs.items() if p[0] == "usage_events" and d["purpose"] == "authoring"]
    assert used and used[0]["role"] == "instructor" and used[0]["task"] == "draft"


def test_draft_nbgrader_cells_get_metadata(client, llm):
    llm.grade_reply = json.dumps({"explanation": "x", "cells": [
        {"cell_type": "markdown", "source": "What is a twist?"},
        {"cell_type": "markdown", "source": "A screw motion.\nMarking: ...",
         "nbgrader": {"grade_id": "twist", "solution": True, "grade": True, "points": 2}}]})
    d = post(client, "assist", task="draft", notebook=notebook(), instruction="twists").json()
    assert d["format"] == "nbgrader" and d["insert_at"] == 5
    ng = d["cells"][1]["metadata"]["nbgrader"]
    assert ng["grade_id"] == "twist" and ng["points"] == 2 and ng["schema_version"] == 3
    assert d["check"]["new_questions"] == [{"id": "twist", "points": 2.0}]


def test_a_draft_that_breaks_the_notebook_is_flagged(client, llm):
    llm.grade_reply = json.dumps({"explanation": "x", "cells": [
        {"cell_type": "markdown", "source": "**Q2** (3)\nWhy?"},
        {"cell_type": "markdown", "source": "##Ans\n##30% a ##30% b"}]})
    d = post(client, "assist", task="draft", notebook=legacy()).json()
    assert d["check"]["ok"] is False and "add up to 60" in d["check"]["error"]
    llm.grade_reply = "not json"
    r = post(client, "assist", task="draft", notebook=legacy())
    assert r.status_code == 502 and "could not be read" in r.json()["detail"]


def test_check_my_rubric_for_the_selected_question(client, llm):
    llm.grade_reply = "### Question jac\nThe rubric doesn't say what partial credit is."
    r = post(client, "assist", task="check", notebook=notebook(), cell_index=4)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["question"] == "jac" and d["report"].startswith("### Question jac")
    text = llm.generate_calls[-1]["messages"][0].plain_text()
    assert "Question jac (3 points" in text and "Question dof" not in text
    d = post(client, "assist", task="check", notebook=notebook()).json()          # no selection: every question
    assert d["question"] is None and "Question dof" in llm.generate_calls[-1]["messages"][0].plain_text()
    assert post(client, "assist", task="check", notebook={"cells": [md("hi")]}).status_code == 422
    assert post(client, "assist", who=TA, task="check", notebook=notebook()).status_code == 403
