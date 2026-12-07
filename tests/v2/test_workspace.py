"""Stamped student notebook, item-keyed workspace sync, and their use by the
tutor and submissions (ARCHITECTURE §15.2)."""

import pytest

from tests.v2.conftest import bearer, ndjson
from tests.v2.test_threads import AID, CH, PROF, RUBRIC_DOF, RUBRIC_JAC, STUD, STUD2, TA, ask, open_thread
from tests.v2.test_threads import setup as _setup  # noqa: F401  (autouse: course + published assignment)

WS = f"/v2/courses/{CH}/assignments/{AID}/workspace"


def student_nb(client, who=STUD):
    r = client.get(f"/v2/courses/{CH}/assignments/{AID}/notebook", headers=bearer(who))
    assert r.status_code == 200, r.text
    return r.json()


def answer_cell(nb, item):
    return next(c for c in nb["cells"] if c["metadata"]["aita"] == {**c["metadata"]["aita"], "item_id": item, "role": "answer"})


def cell(cid, source, item=None, role=None, cell_type="markdown", **kw):
    c = {"cell_id": cid, "source": source, "cell_type": cell_type, **kw}
    if item:
        c["item_id"], c["role"] = item, role or "answer"
    return c


def sync(client, who=STUD, **body):
    return client.post(WS, headers=bearer(who), json=body)


# ---------------------------------------------------------------------------
# Stamped notebook
# ---------------------------------------------------------------------------

def test_stamped_notebook_for_students(client):
    nb = student_nb(client)
    text = str(nb)
    assert RUBRIC_DOF not in text and RUBRIC_JAC not in text
    assert nb["metadata"]["aita"]["assignment_id"] == AID
    assert nb["metadata"]["aita"]["server"] == "http://testserver"
    assert {c["metadata"]["aita"]["item_id"] for c in nb["cells"]} >= {"_preamble", "dof", "jac"}
    assert answer_cell(nb, "dof")["source"] == "YOUR ANSWER HERE"
    client.patch(f"/v2/courses/{CH}/assignments/{AID}", headers=bearer(PROF), json={"status": "draft"})
    assert client.get(f"/v2/courses/{CH}/assignments/{AID}/notebook", headers=bearer(STUD)).status_code == 404
    assert client.get(f"/v2/courses/{CH}/assignments/{AID}/notebook", headers=bearer(TA)).status_code == 200


def test_upload_reports_items(client):
    from tests.v2.test_threads import notebook
    r = client.post(f"/v2/courses/{CH}/assignments", headers=bearer(PROF),
                    json={"assignment_id": "hw2", "notebook": notebook()})
    assert [i["item_id"] for i in r.json()["items"]] == ["_preamble", "dof", "jac"]


# ---------------------------------------------------------------------------
# Sync
# ---------------------------------------------------------------------------

def test_initial_manifest_mirrors_release(client):
    nb = student_nb(client)
    m = client.get(WS, headers=bearer(STUD)).json()
    assert m["rev"] == 0 and m["order"] == [c["id"] for c in nb["cells"]]
    assert all(v["origin"] == "release" for v in m["cells"].values())
    assert m["delivered"] == ["_preamble", "dof", "jac"]


def test_incremental_sync_and_resync(client, fdb):
    nb = student_nb(client)
    dof = answer_cell(nb, "dof")["id"]
    assert sync(client, base_rev=0, cells=[cell(dof, "Six.", "dof")]).json() == {"rev": 1}
    r = sync(client, base_rev=0, cells=[cell(dof, "Seven.", "dof")])  # stale
    assert r.status_code == 409 and r.json()["detail"]["error"] == "resync" and r.json()["detail"]["rev"] == 1
    # Full resync: only the cells sent replace their released versions.
    assert sync(client, base_rev=0, full=True, cells=[cell(dof, "Six!", "dof")]).json() == {"rev": 2}
    m = client.get(WS, headers=bearer(STUD)).json()
    assert m["cells"][dof]["origin"] == "student" and len(m["order"]) == len(nb["cells"])
    # Contents are stored once per distinct hash.
    contents = [p for p in fdb.docs if "contents" in p]
    assert len(contents) == 2
    # A no-op sync does not bump the revision.
    assert sync(client, base_rev=2).json() == {"rev": 2}


def test_order_validation_and_removal(client):
    nb = student_nb(client)
    ids = [c["id"] for c in nb["cells"]]
    assert sync(client, base_rev=0, order=ids[:-1]).status_code == 422
    assert sync(client, base_rev=0, order=ids + ids[:1]).status_code == 422
    r = sync(client, base_rev=0, cells=[cell("scratch-1", "note")], order=ids + ["scratch-1"])
    assert r.json() == {"rev": 1}
    assert sync(client, base_rev=1, removed=["scratch-1"]).json() == {"rev": 2}
    assert "scratch-1" not in client.get(WS, headers=bearer(STUD)).json()["order"]


def test_workspace_privacy(client):
    assert client.get(WS, headers=bearer(STUD), params={"student": STUD2}).status_code == 403
    assert client.get(WS, headers=bearer(TA), params={"student": STUD}).status_code == 200
    assert client.get(WS, headers=bearer("stranger@x.in")).status_code == 403


# ---------------------------------------------------------------------------
# Tutor turns from the workspace
# ---------------------------------------------------------------------------

def test_tutor_turn_with_piggybacked_sync_and_scratch_cells(client, llm, fdb):
    nb = student_nb(client)
    ids = [c["id"] for c in nb["cells"]]
    dof = answer_cell(nb, "dof")["id"]
    order = ids[:ids.index(dof) + 1] + ["mine-1"] + ids[ids.index(dof) + 1:]
    tid = open_thread(client)
    r = client.post(f"/v2/threads/{tid}/messages", headers=bearer(STUD), json={
        "message": "Right?", "client": "jupyterlab",
        "workspace": {"base_rev": 0, "order": order,
                      "cells": [cell(dof, "Three translations", "dof"),
                                cell("mine-1", "plus three rotations", cell_type="markdown")]}})
    assert ndjson(r)[-1]["type"] == "done"
    tail = llm.stream_calls[0]["messages"][-1].plain_text()
    assert "{Student's answer is} Three translations\nplus three rotations" in tail
    snap = fdb.dump("threads", tid, "turns", "000001")["snapshot"]
    assert snap["notebook_sha256"] == "ws:1" and snap["answer_text"].endswith("rotations")
    # Next turn sends nothing: the stored workspace is used.
    ask(client, tid, message="And now?")
    assert "plus three rotations" in llm.stream_calls[1]["messages"][-1].plain_text()


def test_untouched_answer_is_blank_and_prior_answers_included(client, llm):
    nb = student_nb(client)
    dof, jac = answer_cell(nb, "dof")["id"], answer_cell(nb, "jac")["id"]
    sync(client, base_rev=0, cells=[cell(dof, "Six DOF.", "dof")])
    tid = open_thread(client, qid="jac")
    ask(client, tid, message="Help?")
    tail = llm.stream_calls[0]["messages"][-1].plain_text()
    assert "{Student's answers to earlier questions are}\nQuestion dof: Six DOF." in tail
    assert "{Student's answer is} (blank)" in tail
    # The released placeholder itself is never treated as an answer.
    sync(client, base_rev=1, cells=[cell(jac, "YOUR ANSWER HERE", "jac")])
    ask(client, tid, message="Again?")
    assert "{Student's answer is} (blank)" in llm.stream_calls[1]["messages"][-1].plain_text()


def test_stale_workspace_in_message_is_409_before_streaming(client, llm):
    tid = open_thread(client)
    sync(client, base_rev=0, cells=[cell("x1", "a")])
    r = client.post(f"/v2/threads/{tid}/messages", headers=bearer(STUD),
                    json={"message": "hi", "workspace": {"base_rev": 0, "cells": []}})
    assert r.status_code == 409 and llm.stream_calls == []


# ---------------------------------------------------------------------------
# Submissions from the workspace
# ---------------------------------------------------------------------------

def test_submit_from_workspace_and_grade(client, llm, fdb):
    nb = student_nb(client)
    sync(client, base_rev=0, cells=[cell(answer_cell(nb, "dof")["id"], "Six.", "dof")])
    r = client.post(f"/v2/courses/{CH}/assignments/{AID}/submissions", headers=bearer(STUD),
                    json={"from_workspace": True})
    assert r.status_code == 201 and r.json()["answered"] == ["dof"] and r.json()["blank"] == ["jac"]
    sub = fdb.dump("courses", CH, "assignments", AID, "submissions", STUD)
    assert sub["from_workspace"] and sub["responses"]["dof"]["text"] == "Six."
    ev = ndjson(client.post(f"/v2/courses/{CH}/assignments/{AID}/grade", headers=bearer(PROF), json={}))
    assert ev[-1]["graded"][0]["total"] == 1.5


@pytest.mark.parametrize("body", [{}, {"notebook": {"cells": []}, "from_workspace": True}])
def test_submission_needs_exactly_one_source(client, body):
    r = client.post(f"/v2/courses/{CH}/assignments/{AID}/submissions", headers=bearer(STUD), json=body)
    assert r.status_code == 422


def test_submit_from_missing_workspace(client):
    r = client.post(f"/v2/courses/{CH}/assignments/{AID}/submissions", headers=bearer(STUD2),
                    json={"from_workspace": True})
    assert r.status_code == 404


def test_assignment_without_release_falls_back(client, fdb, store):
    fdb.docs.pop(("courses", CH, "assignments", AID, "release", "current"))
    r = client.get(f"/v2/courses/{CH}/assignments/{AID}/notebook", headers=bearer(STUD))
    assert r.status_code == 404 and "re-upload" in r.json()["detail"]
    assert client.get(WS, headers=bearer(STUD)).json()["order"] == []


# ---------------------------------------------------------------------------
# Structured results (instructor-defined device / simulation outputs)
# ---------------------------------------------------------------------------

STATE = {"pose": [[0.0, 1.5], [2.0, 3.0]], "battery_v": 3.71, "reached_goal": True}


def test_manifest_hashes_match_the_released_cells(client):
    from aita_format import cell_sha
    nb = student_nb(client)
    m = client.get(WS, headers=bearer(STUD)).json()
    assert all(m["cells"][c["id"]]["sha256"] == cell_sha(c) for c in nb["cells"])


def test_results_reach_the_tutor_and_change_the_hash(client, llm, fdb):
    from aita_format import canonical_json, content_sha
    nb = student_nb(client)
    dof = answer_cell(nb, "dof")["id"]
    sync(client, base_rev=0, cells=[cell(dof, "run()", "dof", cell_type="code", results=STATE)])
    m = client.get(WS, headers=bearer(STUD)).json()
    assert m["cells"][dof]["sha256"] == content_sha("run()", "", "", STATE) != content_sha("run()")
    stored = next(v for p, v in fdb.docs.items() if "contents" in p)
    assert stored["results_json"] == canonical_json(STATE)  # a string: Firestore has no nested arrays
    tid = open_thread(client)
    ask(client, tid, message="Did it work?")
    tail = llm.stream_calls[0]["messages"][-1].plain_text()
    assert "{The cell results are} " + canonical_json(STATE) in tail
    snap = fdb.dump("threads", tid, "turns", "000001")["snapshot"]
    assert snap["results_json"] == canonical_json(STATE)
    # Same source, new device state: a new hash, so the client syncs it.
    assert sync(client, base_rev=1, cells=[cell(dof, "run()", "dof", cell_type="code",
                                                results={**STATE, "reached_goal": False})]).json() == {"rev": 2}


def test_results_alone_count_as_an_answer(client, llm, fdb):
    nb = student_nb(client)
    dof = answer_cell(nb, "dof")["id"]
    sync(client, base_rev=0, cells=[cell(dof, "YOUR ANSWER HERE", "dof", cell_type="code", results={"dof": 6})])
    r = client.post(f"/v2/courses/{CH}/assignments/{AID}/submissions", headers=bearer(STUD),
                    json={"from_workspace": True})
    assert "dof" in r.json()["answered"]
    ndjson(client.post(f"/v2/courses/{CH}/assignments/{AID}/grade", headers=bearer(PROF), json={}))
    prompts = [c["messages"][-1].plain_text() for c in llm.generate_calls]
    assert any('{The student\'s cell results are:} {"dof":6}' in p for p in prompts)


def test_results_from_an_uploaded_notebook(client, fdb):
    from aita_format import RESULT_MIME
    nb = student_nb(client)
    c = answer_cell(nb, "dof")
    c.update(cell_type="code", source="count_dof()", execution_count=1)
    c.setdefault("outputs", []).append({"output_type": "display_data", "metadata": {},
                                        "data": {RESULT_MIME: {"dof": 6}}})
    client.post(f"/v2/courses/{CH}/assignments/{AID}/submissions", headers=bearer(STUD), json={"notebook": nb})
    sub = fdb.dump("courses", CH, "assignments", AID, "submissions", STUD)
    assert sub["responses"]["dof"]["results_json"] == '{"dof":6}'


def test_results_size_limit(client):
    import platform_config
    platform_config.use(platform_config.with_overrides({"storage": {"workspace_result_bytes": 100}}))
    r = sync(client, base_rev=0, cells=[cell("x1", "a", results={"samples": list(range(100))})])
    assert r.status_code == 413 and "results exceed" in r.json()["detail"]
