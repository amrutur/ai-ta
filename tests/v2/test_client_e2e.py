"""The notebook client (packages/aita-client) against the real v2 app, in process.

Covers what the Colab/Jupyter panel does: sign in (device flow, connect key),
fetch the stamped notebook, ask the tutor with incremental workspace sync,
recover from a sync made on another device, read history, submit.
"""

import asyncio
import datetime as dt
import json

import pytest
from aita import auth
from aita.api import Client
from aita.errors import AitaError
from aita.session import Session, target_from

from tests.v2.conftest import bearer, login
from tests.v2.test_device_auth import approve
from v2 import authz, device_auth, routes_threads

SERVER = "http://testserver"
PROF, STUD = "prof@x.in", "stud@x.in"
CH, AID = "c1", "hw1"


def md(src, **nbg):
    c = {"cell_type": "markdown", "metadata": {}, "source": src}
    if nbg:
        c["metadata"]["nbgrader"] = {"schema_version": 3, **nbg}
    return c


SOURCE = {"nbformat": 4, "nbformat_minor": 5, "metadata": {}, "cells": [
    md("Rigid bodies"),
    md("How many degrees of freedom does a rigid body in 3D have?"),
    md("Six: three translations and three rotations.", grade_id="dof", solution=True, grade=True, points=2),
    md("Define the manipulator Jacobian."),
    md("Maps joint velocities to end-effector velocities.", grade_id="jac", solution=True, grade=True, points=3)]}


@pytest.fixture(autouse=True)
def setup(client, fdb, store, tmp_path, monkeypatch):
    monkeypatch.setenv("AITA_CREDENTIALS", str(tmp_path / "credentials.json"))
    monkeypatch.delenv("AITA_TOKEN", raising=False)
    fdb.seed(f"courses/{CH}", {"course_name": "Robotics", "enrollment_mode": "approval", "org_id": "iisc"})
    fdb.seed("orgs/iisc", {"name": "IISc", "status": "active"})
    for who, role in [(PROF, "instructor"), (STUD, "student")]:
        asyncio.run(store.set_member(CH, who, role, "active", "manual"))
    tok, _ = authz.issue_access_token(PROF, "Prof")
    r = Client(SERVER, tok, http=client).request(
        "POST", f"/courses/{CH}/assignments", json={"assignment_id": AID, "notebook": SOURCE, "publish": True})
    assert r["assignment_id"] == AID
    routes_threads._busy.clear()


def student_session(client, holder) -> Session:
    tok, _ = authz.issue_access_token(STUD, "Stud")
    s = Session(target_from(holder["nb"]), tok, client_kind="jupyter", read_notebook=lambda: holder["nb"],
                http=client)
    return s


def answer_cell(nb, item):
    return next(c for c in nb["cells"] if (c["metadata"].get("aita") or {}).get("item_id") == item
                and c["metadata"]["aita"].get("role") == "answer")


def downloaded(client) -> dict:
    tok, _ = authz.issue_access_token(STUD, "Stud")
    nb = Client(SERVER, tok, http=client).notebook(CH, AID)
    assert nb["metadata"]["aita"]["server"] == SERVER
    return nb


def capture(client) -> list[dict]:
    """JSON bodies of the requests the client sends, by path."""
    sent = []

    def hook(request):
        if request.method == "POST" and request.content:
            sent.append({"path": request.url.path, "body": json.loads(request.content)})
    client.event_hooks["request"].append(hook)
    return sent


def test_ask_syncs_only_changed_cells_and_submits(client, llm, fdb):
    holder = {"nb": downloaded(client)}
    answer_cell(holder["nb"], "dof")["source"] = "Six degrees of freedom."
    s = student_session(client, holder)
    assert [q["id"] for q in s.questions()] == ["dof", "jac"]
    sent = capture(client)

    events = list(s.ask("dof", "Is this right?"))
    assert events[0]["type"] == "start" and events[0]["workspace_rev"] == 1
    assert "".join(e.get("text", "") for e in events if e["type"] == "delta") == "Good start. Think about joints."
    assert events[-1]["type"] == "done"
    msg = next(x["body"] for x in sent if x["path"].endswith("/messages"))
    assert msg["client"] == "jupyter"
    assert [c["cell_id"] for c in msg["workspace"]["cells"]] == [answer_cell(holder["nb"], "dof")["metadata"]["aita"]["cell_id"]]
    assert "Six degrees of freedom." in json.dumps(llm.stream_calls[-1]["messages"], default=str)

    # Nothing changed: the next turn syncs no cells and still builds on the last revision.
    sent.clear()
    list(s.ask("dof", "And now?"))
    msg = next(x["body"] for x in sent if x["path"].endswith("/messages"))
    assert msg["workspace"]["cells"] == [] and msg["workspace"]["base_rev"] == 1

    # One more answer: only that cell travels.
    answer_cell(holder["nb"], "jac")["source"] = "It maps joint rates to tip velocity."
    sent.clear()
    list(s.ask("jac", "Is the Jacobian part ok?"))
    msg = next(x["body"] for x in sent if x["path"].endswith("/messages"))
    assert [c["item_id"] for c in msg["workspace"]["cells"]] == ["jac"]

    turns = s.history("dof")
    assert [t["role"] for t in turns] == ["student", "tutor", "student", "tutor"]

    out = s.submit()
    assert out["attempt"] == 1 and set(out["answered"]) == {"dof", "jac"}
    assert s.my_submission()["status"] == "submitted"


def test_sync_from_another_device_is_recovered(client, llm):
    holder = {"nb": downloaded(client)}
    a, b = student_session(client, holder), student_session(client, holder)
    answer_cell(holder["nb"], "dof")["source"] = "Six."
    list(a.ask("dof", "first"))
    answer_cell(holder["nb"], "dof")["source"] = "Six, from the laptop."
    list(b.ask("dof", "second"))            # b's first sync: it loads the manifest
    answer_cell(holder["nb"], "dof")["source"] = "Six, back on Colab."
    events = list(a.ask("dof", "third"))    # a's base revision is stale: 409, reload, resend
    assert events[0]["type"] == "start" and events[0]["workspace_rev"] == 3
    assert "back on Colab" in json.dumps(llm.stream_calls[-1]["messages"], default=str)


def test_general_thread_and_plain_notebook(client, llm):
    # A notebook not downloaded from AI-TA is sent whole, and the general thread needs no question.
    plain = {"nbformat": 4, "nbformat_minor": 5, "metadata": {}, "cells": [md("Six.", grade_id="dof", solution=True)]}
    tok, _ = authz.issue_access_token(STUD, "Stud")
    s = Session(target_from(None, SERVER, CH, AID), tok, client_kind="colab", read_notebook=lambda: plain, http=client)
    sent = capture(client)
    text = "".join(e.get("text", "") for e in s.ask(None, "What is this assignment about?") if e["type"] == "delta")
    assert text
    msg = next(x["body"] for x in sent if x["path"].endswith("/messages"))
    assert "workspace" not in msg and msg["notebook"]["cells"][0]["source"] == "Six."


def test_refusal_raises_with_the_server_message(client, llm, fdb):
    holder = {"nb": downloaded(client)}
    s = student_session(client, holder)
    fdb.docs[("courses", CH)]["isactive_tutor"] = False
    with pytest.raises(AitaError) as e:
        list(s.ask("dof", "hello"))
    assert e.value.status == 503


def test_device_flow_and_connect_key(client, monkeypatch):
    # The server refuses polls faster than its interval (slow_down); the client
    # sleeps between polls, here on a fake clock.
    now = {"t": dt.datetime.now(dt.UTC) - dt.timedelta(minutes=1)}
    monkeypatch.setattr(device_auth, "utcnow", lambda: now["t"])

    def sleep(s):
        now["t"] += dt.timedelta(seconds=s)

    flow = auth.start_device_flow(SERVER, client="aita-client (test)", http=client)
    assert flow.poll_once() is None                       # not approved yet
    login(client, STUD, "Stud")
    approve(client, flow.user_code)
    tok = flow.poll(sleep=sleep)
    assert tok.email == STUD and tok.valid
    assert auth.load_token(SERVER).access_token == tok.access_token  # cached
    assert Client(SERVER, tok.access_token, http=client).me()["email"] == STUD

    # A connect key from an LMS launch is an approved device code: it is redeemed once.
    flow2 = auth.start_device_flow(SERVER, http=client)
    approve(client, flow2.user_code)
    assert auth.redeem_connect_key(SERVER, flow2.device_code, http=client).email == STUD
    with pytest.raises(AitaError):
        auth.redeem_connect_key(SERVER, flow2.device_code, http=client)


def test_regrade_request_from_the_client(client, llm):
    holder = {"nb": downloaded(client)}
    answer_cell(holder["nb"], "dof")["source"] = "Six."
    s = student_session(client, holder)
    s.submit()
    with pytest.raises(AitaError) as e:
        s.request_regrade("dof", "Both rotations and translations are there.")
    assert e.value.status == 409 and "released" in str(e.value)
    base, prof = f"/v2/courses/{CH}/assignments/{AID}", bearer(PROF)
    assert client.post(f"{base}/grade", json={}, headers=prof).status_code == 200
    assert client.post(f"{base}/grades/release", json={"release": True}, headers=prof).status_code == 200
    r = s.request_regrade("dof", "Both rotations and translations are there.")
    assert r["status"] == "open"
    mine = s.my_submission()
    assert mine["regrade_limit"] == 1 and [x["question_id"] for x in mine["regrade_requests"]] == ["dof"]
