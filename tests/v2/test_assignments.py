"""Assignment upload in nbgrader / Otter / legacy formats, redaction, v1 mirror."""

import json
import pathlib

import pytest

from tests.v2.conftest import bearer
from v2 import bridge

PROF, STUD, TA = "prof@x.in", "stud@x.in", "ta@x.in"
CH = "c1"
EXAMPLES = pathlib.Path(__file__).resolve().parents[2] / "examples"


def md(src, **nbg):
    c = {"cell_type": "markdown", "metadata": {}, "source": src}
    if nbg:
        c["metadata"]["nbgrader"] = {"schema_version": 3, **nbg}
    return c


def nb(*cells):
    return {"nbformat": 4, "nbformat_minor": 5, "metadata": {}, "cells": list(cells)}


NBGRADER = nb(md("Intro"), md("Explain DOF."), md("Six.", grade_id="dof", solution=True, grade=True, points=2))
OTTER = nb({"cell_type": "raw", "metadata": {}, "source": "# BEGIN QUESTION\nname: q1\npoints: 3\nmanual: true"},
           md("Why median?"), {"cell_type": "raw", "metadata": {}, "source": "# BEGIN SOLUTION"},
           md("Robust to outliers."), {"cell_type": "raw", "metadata": {}, "source": "# END SOLUTION"},
           {"cell_type": "raw", "metadata": {}, "source": "# END QUESTION"})


@pytest.fixture(autouse=True)
def course(fdb, store):
    import asyncio
    fdb.seed(f"courses/{CH}", {"course_name": "C", "enrollment_mode": "approval"})
    asyncio.run(store.set_member(CH, PROF, "instructor", "active", "manual"))
    asyncio.run(store.set_member(CH, STUD, "student", "active", "manual"))
    asyncio.run(store.set_member(CH, TA, "ta", "active", "manual"))


def upload(client, aid, notebook, who=PROF, **kw):
    return client.post(f"/v2/courses/{CH}/assignments", headers=bearer(who),
                       json={"assignment_id": aid, "notebook": notebook, **kw})


def test_upload_each_format(client):
    quiz = json.loads((EXAMPLES / "Quiz_Example.ipynb").read_text())
    for aid, notebook, fmt, n in [("hw1", NBGRADER, "nbgrader", 1), ("hw2", OTTER, "otter", 1), ("quiz", quiz, "legacy", 2)]:
        r = upload(client, aid, notebook)
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["format"] == fmt and body["num_questions"] == n and body["status"] == "draft"


def test_only_instructor_uploads(client):
    assert upload(client, "hw1", NBGRADER, who=TA).status_code == 403
    assert upload(client, "hw1", NBGRADER, who=STUD).status_code == 403


def test_bad_notebook_422(client):
    r = upload(client, "hw1", nb(md("no questions here")))
    assert r.status_code == 422 and "format" in r.json()["detail"].lower()
    bad = {"cells": [{"cell_type": "raw", "metadata": {}, "source": "# BEGIN QUESTION\n: : bad yaml ["}]}
    assert upload(client, "hw1", bad).status_code == 422
    assert upload(client, "../etc", NBGRADER).status_code == 422


def test_warnings_and_versioning(client):
    no_answer = nb(md("**Q1**\nWhat?"), md("##Ans\n"))
    r = upload(client, "hw1", no_answer).json()
    assert any("no model answer" in w for w in r["warnings"])
    assert upload(client, "hw1", NBGRADER).json()["version"] == 2


def test_student_visibility_and_redaction(client):
    upload(client, "hw1", NBGRADER)
    assert client.get(f"/v2/courses/{CH}/assignments", headers=bearer(STUD)).json()["assignments"] == []
    assert client.get(f"/v2/courses/{CH}/assignments/hw1", headers=bearer(STUD)).status_code == 404

    client.patch(f"/v2/courses/{CH}/assignments/hw1", json={"status": "published"}, headers=bearer(PROF))
    listing = client.get(f"/v2/courses/{CH}/assignments", headers=bearer(STUD)).json()["assignments"]
    assert [a["assignment_id"] for a in listing] == ["hw1"]
    view = client.get(f"/v2/courses/{CH}/assignments/hw1", headers=bearer(STUD)).json()
    text = json.dumps(view)
    assert "Six." not in text and "rubric" not in text and "response" not in text
    assert view["questions"][0]["prompt"] == "Explain DOF."

    staff = client.get(f"/v2/courses/{CH}/assignments/hw1", headers=bearer(TA)).json()
    assert staff["assignment"]["questions"][0]["response"] == "Six."


def test_v1_mirror_and_cache(client, fdb, monkeypatch):
    cache = {CH: {"course_name": "C"}}
    monkeypatch.setattr(bridge, "v1_course_cache", cache)
    quiz = json.loads((EXAMPLES / "Quiz_Example.ipynb").read_text())
    upload(client, "quiz", quiz)
    v1 = fdb.dump("courses", CH, "Notebooks", "quiz")
    assert v1["assignment_type"] == "q&a" and v1["max_marks"] == 6.0 and v1["isactive_eval"] is False
    assert v1["questions"]["1"]["marks"] == 2.0
    assert abs(sum(c["percent"] for c in v1["answers"]["1"]) - 100) < 1e-6
    assert cache[CH]["quiz"]["questions"]["2"]["marks"] == 4.0

    client.patch(f"/v2/courses/{CH}/assignments/quiz", json={"status": "published"}, headers=bearer(PROF))
    assert fdb.dump("courses", CH, "Notebooks", "quiz")["isactive_eval"] is True
    assert cache[CH]["quiz"]["isactive_eval"] is True


def test_images_not_stored(client, fdb):
    img = {"output_type": "display_data", "data": {"image/png": "A" * 5000, "text/plain": "<Figure>"}, "metadata": {}}
    notebook = nb(md("**Q1** (1)\nPlot it"), {"cell_type": "code", "metadata": {}, "source": "## Ans\nplot()",
                                                "outputs": [img], "execution_count": 1})
    assert upload(client, "hw1", notebook).status_code == 201
    assert "AAAA" not in json.dumps(fdb.dump("courses", CH, "assignments", "hw1"), default=str)
