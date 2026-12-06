"""Tutor threads: open, stream a turn, snapshots, prompt contents, hidden
assessment, interaction log, usage, and every refusal path (ARCHITECTURE §9)."""

import asyncio

import pytest

from tests.v2.conftest import ADMIN, RAG_TEXT, bearer, ndjson
from v2 import routes_threads, tutor

PROF, STUD, STUD2, TA = "prof@x.in", "stud@x.in", "other@x.in", "ta@x.in"
CH, AID = "c1", "hw1"
RUBRIC_DOF = "Six: three translations and three rotations."
RUBRIC_JAC = "Maps joint velocities to end-effector velocities."


def md(src, **nbg):
    c = {"cell_type": "markdown", "metadata": {}, "source": src}
    if nbg:
        c["metadata"]["nbgrader"] = {"schema_version": 3, **nbg}
    return c


def nb(*cells):
    return {"nbformat": 4, "nbformat_minor": 5, "metadata": {}, "cells": list(cells)}


def notebook(dof_answer=RUBRIC_DOF, jac_answer=RUBRIC_JAC):
    return nb(md("Rigid bodies"),
              md("How many degrees of freedom does a rigid body in 3D have?"),
              md(dof_answer, grade_id="dof", solution=True, grade=True, points=2),
              md("Define the manipulator Jacobian."),
              md(jac_answer, grade_id="jac", solution=True, grade=True, points=3))


@pytest.fixture(autouse=True)
def setup(client, fdb, store):
    fdb.seed(f"courses/{CH}", {"course_name": "Robotics", "course_topics": "kinematics",
                               "enrollment_mode": "approval", "org_id": "iisc"})
    fdb.seed("orgs/iisc", {"name": "IISc", "status": "active"})
    for who, role in [(PROF, "instructor"), (STUD, "student"), (STUD2, "student"), (TA, "ta")]:
        asyncio.run(store.set_member(CH, who, role, "active", "manual"))
    r = client.post(f"/v2/courses/{CH}/assignments", headers=bearer(PROF),
                    json={"assignment_id": AID, "notebook": notebook(), "publish": True})
    assert r.status_code == 201, r.text
    doc = fdb.docs[("courses", CH, "assignments", AID)]
    doc["assignment"]["questions"][0]["objectives"] = ["dof", "rigid-body"]
    routes_threads._busy.clear()


def open_thread(client, who=STUD, qid="dof"):
    r = client.post(f"/v2/courses/{CH}/assignments/{AID}/threads", headers=bearer(who), json={"question_id": qid})
    assert r.status_code == 200, r.text
    return r.json()["thread_id"]


def ask(client, tid, who=STUD, message="Is my answer right?", notebook_json=None):
    body = {"message": message, "client": "jupyterlab"}
    if notebook_json is not None:
        body["notebook"] = notebook_json
    return client.post(f"/v2/threads/{tid}/messages", headers=bearer(who), json=body)


def events(fdb, kind):
    return [d for p, d in fdb.docs.items() if p[0] == "interaction_events" and d["type"] == kind]


# ---------------------------------------------------------------------------
# Opening threads
# ---------------------------------------------------------------------------

def test_open_thread_is_idempotent_and_per_student(client):
    t1 = open_thread(client)
    assert open_thread(client) == t1
    assert open_thread(client, who=STUD2) != t1
    assert open_thread(client, qid="jac") != t1
    assert open_thread(client, qid=None) != t1  # general thread


def test_open_thread_refusals(client, fdb):
    r = client.post(f"/v2/courses/{CH}/assignments/{AID}/threads", headers=bearer(STUD), json={"question_id": "nope"})
    assert r.status_code == 404
    r = client.post(f"/v2/courses/{CH}/assignments/{AID}/threads", headers=bearer("stranger@x.in"), json={})
    assert r.status_code == 403
    client.patch(f"/v2/courses/{CH}/assignments/{AID}", headers=bearer(PROF), json={"status": "draft"})
    r = client.post(f"/v2/courses/{CH}/assignments/{AID}/threads", headers=bearer(STUD), json={})
    assert r.status_code == 404
    # Staff can rehearse on a draft.
    assert client.post(f"/v2/courses/{CH}/assignments/{AID}/threads", headers=bearer(TA), json={}).status_code == 200


# ---------------------------------------------------------------------------
# A full turn
# ---------------------------------------------------------------------------

def test_turn_streams_and_is_recorded(client, llm, fdb):
    tid = open_thread(client)
    r = ask(client, tid, notebook_json=notebook(dof_answer="Three, I think."))
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/x-ndjson")
    ev = ndjson(r)
    assert [e["type"] for e in ev] == ["start", "delta", "delta", "done"]
    assert "".join(e["text"] for e in ev if e["type"] == "delta") == "Good start. Think about joints."
    assert ev[0]["turn"] == 1 and ev[-1]["turn"] == 2 and ev[-1]["model"] == "fake-tutor"

    turns = fdb.dump("threads", tid, "turns", "000001"), fdb.dump("threads", tid, "turns", "000002")
    assert turns[0]["role"] == "student" and turns[0]["client"] == "jupyterlab"
    assert turns[0]["snapshot"]["answer_text"] == "Three, I think."
    assert turns[1]["role"] == "tutor" and turns[1]["usage"]["total_tokens"] == 125
    # Hidden assessment: clamped to the question's own objectives.
    assert turns[1]["assessment"] == {"correctness": 0.6, "objectives": ["dof"], "misconceptions": ["counts links"],
                                      "hint_level": 1, "off_topic": False}
    thread = fdb.dump("threads", tid)
    assert thread["turn_count"] == 2 and thread["last_snapshot"]["answer_text"] == "Three, I think."

    (log,) = events(fdb, "tutor_turn")
    assert log["student"] == STUD and log["question_id"] == "dof" and log["assessment"]["correctness"] == 0.6
    assert log["snapshot"]["answer_text"] == "Three, I think." and log["client"] == "jupyterlab"

    usage = [d for p, d in fdb.docs.items() if p[0] == "usage_events"]
    assert sorted(u["purpose"] for u in usage) == ["assessment", "tutor"]
    month = next(d for p, d in fdb.docs.items() if p[0] == "usage_monthly")
    assert month["org_id"] == "iisc" and month["total_tokens"] == 125 + 60 and month["calls"] == 2
    assert month["by_course"][CH]["calls"] == 2 and month["by_purpose"]["tutor"]["total_tokens"] == 125


def test_prompt_contents(client, llm):
    tid = open_thread(client)
    ask(client, tid, message="Why not three?", notebook_json=notebook(dof_answer="Three, I think."))
    call = llm.stream_calls[0]
    assert call["role"] == "tutor"
    assert "Robotics" in call["system"] and "kinematics" in call["system"] and tutor.TUTOR_RULES in call["system"]
    # Stable part (system instruction): question, rubric, course material.
    for expected in ["{The question is} (Question dof, 2 points) How many degrees of freedom",
                     "{The rubric is} (100%): " + RUBRIC_DOF,
                     "{Relevant course material:} " + RAG_TEXT]:
        assert expected in call["system"], expected
    # Volatile tail: only the student's answer and message.
    (msg,) = call["messages"]
    assert msg.plain_text() == "{Student's answer is} Three, I think.\n\n{Student's comment is} Why not three?"
    assert RUBRIC_JAC not in call["system"]  # only this question's rubric
    # Retrieval is keyed on the question, not the message.
    assert llm.rag_calls == [(CH, "How many degrees of freedom does a rigid body in 3D have?")]


def test_prompt_prefix_is_stable_across_turns(client, llm, fdb):
    tid = open_thread(client)
    ask(client, tid, message="One", notebook_json=notebook(dof_answer="Three."))
    ask(client, tid, message="Two", notebook_json=notebook(dof_answer="Six."))
    ask(client, tid, message="Three")
    systems = {c["system"] for c in llm.stream_calls}
    assert len(systems) == 1  # identical prefix -> implicit caching applies
    assert len(llm.rag_calls) == 1  # course material retrieved once per thread
    msgs = llm.stream_calls[2]["messages"]
    assert [m.role for m in msgs] == ["user", "model", "user", "model", "user"]
    assert "Six." in msgs[-1].plain_text()


def test_course_material_is_shared_per_question_and_refreshed_daily(client, llm, fdb):
    import datetime as dt

    from v2 import cache
    t1, t2 = open_thread(client), open_thread(client, who=STUD2)
    ask(client, t1)
    ask(client, t2, who=STUD2)
    assert len(llm.rag_calls) == 1  # one retrieval serves every student on the question
    assert llm.stream_calls[0]["system"] == llm.stream_calls[1]["system"]  # identical, cacheable prefix
    assert llm.stream_calls[0]["cache_label"] == f"{CH}/{AID}/dof"
    fdb.docs[("courses", CH, "assignments", AID, "question_context", "dof")]["rag_at"] -= dt.timedelta(hours=25)
    cache.clear()
    ask(client, t1)
    assert len(llm.rag_calls) == 2
    # An edited question (different retrieval query) is re-fetched at once.
    fdb.docs[("courses", CH, "assignments", AID, "question_context", "dof")]["query_sha256"] = "old"
    cache.clear()
    ask(client, t1)
    assert len(llm.rag_calls) == 3


def test_reads_per_message_are_bounded(client, llm, fdb):
    tid = open_thread(client)
    for i in range(12):  # 24 turns stored
        ask(client, tid, message=f"m{i}")
    fdb.reads = 0
    ask(client, tid, message="last")
    history = llm.stream_calls[-1]["messages"][:-1]
    assert len(history) == 20  # tutor.history_turns in platform-config.yaml, newest kept
    assert history[0].plain_text() == "m2"
    # Course and assignment came from the in-process cache; the turn history
    # is one bounded query. Thread, membership, quota counter, turns, writes'
    # reads etc. stay well under the 24 stored turns.
    assert fdb.reads <= 6, fdb.reads


def test_assignment_update_invalidates_cache(client, llm):
    tid = open_thread(client)
    ask(client, tid)
    r = client.post(f"/v2/courses/{CH}/assignments", headers=bearer(PROF),
                    json={"assignment_id": AID, "notebook": notebook(dof_answer="Six (updated)."), "publish": True})
    assert r.status_code == 201
    ask(client, tid)
    assert "Six (updated)." in llm.stream_calls[-1]["system"]


def test_rubric_comes_from_stored_assignment_not_student_notebook(client, llm):
    tid = open_thread(client)
    tampered = notebook(dof_answer="Three.")
    tampered["cells"][2]["metadata"]["nbgrader"]["points"] = 100
    ask(client, tid, notebook_json=tampered)
    system = llm.stream_calls[0]["system"]
    assert "2 points" in system and "{The rubric is} (100%): " + RUBRIC_DOF in system


def test_rubric_never_reaches_the_student(client, llm, fdb):
    tid = open_thread(client)
    r = ask(client, tid, notebook_json=notebook(dof_answer="Three."))
    student_visible = [
        r.text,
        client.get(f"/v2/threads/{tid}", headers=bearer(STUD)).text,
        client.post(f"/v2/courses/{CH}/assignments/{AID}/threads", headers=bearer(STUD), json={"question_id": "dof"}).text,
        client.get(f"/v2/courses/{CH}/assignments/{AID}", headers=bearer(STUD)).text,
        client.get(f"/v2/courses/{CH}/assignments/{AID}/threads", headers=bearer(STUD)).text,
    ]
    for body in student_visible:
        assert RUBRIC_DOF not in body and RUBRIC_JAC not in body
    view = client.get(f"/v2/threads/{tid}", headers=bearer(STUD)).json()
    assert "assessment" not in view["turns"][1] and "usage" not in view["turns"][1]
    staff_view = client.get(f"/v2/threads/{tid}", headers=bearer(TA)).json()
    assert staff_view["turns"][1]["assessment"]["hint_level"] == 1


def test_history_and_snapshot_reuse(client, llm):
    tid = open_thread(client)
    ask(client, tid, message="First?", notebook_json=notebook(dof_answer="Three."))
    llm.reply = ["Second reply."]
    ask(client, tid, message="And now?")  # no notebook: last snapshot is reused
    msgs = llm.stream_calls[1]["messages"]
    assert [m.role for m in msgs] == ["user", "model", "user"]
    assert msgs[0].plain_text() == "First?" and msgs[1].plain_text() == "Good start. Think about joints."
    assert "{Student's answer is} Three." in msgs[2].plain_text()


def test_missing_question_cell_is_reported_to_model(client, llm):
    tid = open_thread(client)
    ask(client, tid, notebook_json=nb(md("unrelated")))
    assert "answer cell for this question was not found" in llm.stream_calls[0]["messages"][-1].plain_text()


def test_general_thread_has_overview_and_no_rubric(client, llm):
    tid = open_thread(client, qid=None)
    ask(client, tid, message="Where do I start?")
    block = llm.stream_calls[0]["system"].split(tutor.TUTOR_RULES, 1)[1]  # after the course prompt
    assert "Question dof (2 points)" in block and "Question jac (3 points)" in block
    assert RUBRIC_DOF not in block and "{The rubric is}" not in block
    assert llm.stream_calls[0]["messages"][-1].plain_text() == "{Student's comment is} Where do I start?"


def test_image_output_is_sent_as_inline_part(client, llm):
    tid = open_thread(client)
    student = notebook(dof_answer="See plot.")
    student["cells"][2] = {**student["cells"][2], "cell_type": "code", "execution_count": 1,
                           "outputs": [{"output_type": "display_data", "metadata": {},
                                        "data": {"image/png": "iVBORw0KGgo=", "text/plain": "<Figure>"}}]}
    ask(client, tid, notebook_json=student)
    parts = llm.stream_calls[0]["messages"][-1].parts
    assert any(p.get("inline_data", {}).get("mime_type") == "image/png" for p in parts)


# ---------------------------------------------------------------------------
# Access and refusals
# ---------------------------------------------------------------------------

def test_only_owner_posts_and_staff_reads(client, llm):
    tid = open_thread(client)
    ask(client, tid)
    assert ask(client, tid, who=STUD2).status_code == 404
    assert client.get(f"/v2/threads/{tid}", headers=bearer(STUD2)).status_code == 404
    assert client.get(f"/v2/threads/{tid}", headers=bearer(TA)).status_code == 200
    assert ask(client, tid, who=TA).status_code == 404  # staff read, never post as the student
    listing = client.get(f"/v2/courses/{CH}/assignments/{AID}/threads", headers=bearer(TA)).json()["threads"]
    assert [t["student"] for t in listing] == [STUD]
    assert client.get(f"/v2/courses/{CH}/assignments/{AID}/threads", headers=bearer(STUD2)).json() == {"threads": []}


def test_removed_or_pending_student_refused(client, llm, store):
    tid = open_thread(client)
    asyncio.run(store.set_member(CH, STUD, "student", "pending", "manual"))
    r = ask(client, tid)
    assert r.status_code == 403 and "awaiting" in r.json()["detail"]
    asyncio.run(store.set_member(CH, STUD, "student", "removed", "manual"))
    assert ask(client, tid).status_code == 403
    assert llm.stream_calls == []


def test_tutor_switched_off(client, llm):
    tid = open_thread(client)
    client.patch(f"/v2/courses/{CH}", headers=bearer(PROF), json={"isactive_tutor": False})
    assert ask(client, tid).status_code == 503
    assert ask(client, open_thread(client, who=PROF), who=PROF).status_code == 200  # staff unaffected


def test_quota_exhausted(client, llm, fdb):
    tid = open_thread(client)
    client.patch("/v2/platform/orgs/iisc", headers=bearer(ADMIN), json={"quota": {"monthly_tokens": 100}})
    ask(client, tid)  # 125 tokens: now over quota
    r = ask(client, tid)
    assert r.status_code == 402 and "budget" in r.json()["detail"] and "token" not in r.json()["detail"]
    staff = ndjson(ask(client, open_thread(client, who=PROF), who=PROF))
    assert staff[-1]["type"] == "done" and "of its monthly AI budget" in staff[-1]["notice"]


def test_rate_limit(client, llm, fdb):
    from rate_limiter import student_rate_limiter
    student_rate_limiter.clear_course(CH)
    fdb.docs[("courses", CH)]["student_rate_limit"] = 1
    tid = open_thread(client)
    assert ask(client, tid).status_code == 200
    r = ask(client, tid)
    assert r.status_code == 429 and "limit of 1" in r.json()["detail"]
    student_rate_limiter.clear_course(CH)


def test_concurrent_message_on_same_thread_conflicts(client, llm):
    tid = open_thread(client)
    routes_threads._busy[tid] = __import__("time").monotonic()
    assert ask(client, tid).status_code == 409
    routes_threads._busy.clear()
    assert ask(client, tid).status_code == 200
    assert tid not in routes_threads._busy  # released after the stream


def test_bad_notebook_is_422(client, llm):
    tid = open_thread(client)
    assert ask(client, tid, notebook_json={"cells": "not-a-list"}).status_code == 422


# ---------------------------------------------------------------------------
# Failures inside the stream
# ---------------------------------------------------------------------------

def test_model_failure_is_public_and_nothing_stored(client, llm, fdb):
    import model_registry
    llm.stream_error = model_registry.ModelUnavailableError(
        "tutor", ["gemini-x"], Exception("projects/secret-project/... not found"))
    tid = open_thread(client)
    ev = ndjson(ask(client, tid))
    assert [e["type"] for e in ev] == ["start", "error"]
    assert "temporarily unavailable" in ev[1]["detail"] and "secret-project" not in ev[1]["detail"]
    assert fdb.dump("threads", tid)["turn_count"] == 0
    assert fdb.dump("threads", tid, "turns", "000001") is None
    assert events(fdb, "tutor_error")[0]["error"] == "ModelUnavailableError"
    assert tid not in routes_threads._busy


def test_empty_reply_is_an_error(client, llm, fdb):
    llm.reply = ["", "  "]
    ev = ndjson(ask(client, open_thread(client)))
    assert ev[-1]["type"] == "error"


def test_assessment_failure_does_not_affect_reply(client, llm, fdb):
    llm.assessment = "not json"
    tid = open_thread(client)
    ev = ndjson(ask(client, tid))
    assert ev[-1]["type"] == "done"
    turn = fdb.dump("threads", tid, "turns", "000002")
    assert "assessment" not in turn and "not JSON" in turn["assessment_error"]
    (log,) = events(fdb, "tutor_turn")
    assert log["assessment"] is None and log["assessment_error"]


def test_assessment_can_be_disabled(client, llm, fdb):
    client.patch(f"/v2/courses/{CH}", headers=bearer(PROF), json={"assessment_enabled": False})
    ask(client, open_thread(client))
    assert llm.generate_calls == []
    assert len(events(fdb, "tutor_turn")) == 1


def test_next_activity_stub(client):
    r = client.get(f"/v2/courses/{CH}/assignments/{AID}/next", headers=bearer(STUD))
    assert r.status_code == 200 and r.json() == {"activity": None}
