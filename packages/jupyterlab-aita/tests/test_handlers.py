"""The server extension's routes against a fake AI-TA server.

The panel's requests go through Jupyter (``jp_fetch``) to these routes,
which call AI-TA through ``aita-client`` over an ``httpx.MockTransport``.
The client library itself is tested against the real app in
``tests/v2/test_client_e2e.py``.
"""

from __future__ import annotations

import json

import httpx
import pytest
from jupyterlab_aita.handlers import State, item_map
from tornado.httpclient import HTTPClientError

SERVER = "https://aita.test"
META = {"server": SERVER, "course_handle": "c1", "assignment_id": "hw1"}


class FakeAita:
    """Just enough of /v2 for the panel: device flow, assignment, threads, a
    streamed reply, workspace, submissions."""

    def __init__(self):
        self.approved = False
        self.valid_tokens = {"tok"}
        self.sent: list[tuple[str, dict]] = []
        self.submission = None
        self.min_panel: str | None = None   # "0.9.0": refuse older jupyterlab-aita, like the server
        self.client_headers: list[str] = []
        self.role = "student"

    def __call__(self, req: httpx.Request) -> httpx.Response:
        path, method = req.url.path, req.method
        body = json.loads(req.content) if req.content and req.headers.get("content-type") == "application/json" \
            else dict(httpx.QueryParams(req.content.decode())) if req.content else {}
        if method == "POST":
            self.sent.append((path, body))
        self.client_headers.append(req.headers.get("X-AITA-Client", ""))
        if self.min_panel and "jupyterlab-aita/" + self.min_panel not in self.client_headers[-1]:
            return httpx.Response(426, json={"detail": {"error": "client_too_old", "message":
                                  "This AI-TA server needs jupyterlab-aita 0.9.0 or newer (you have 0.1.0). "
                                  "Update: pip install -U jupyterlab-aita, then restart JupyterLab."}})
        if path == "/v2/auth/device":
            return httpx.Response(200, json={
                "device_code": "dc", "user_code": "WXYZ-1234", "verification_uri": f"{SERVER}/device",
                "verification_uri_complete": f"{SERVER}/device?code=WXYZ-1234", "interval": 1, "expires_in": 600})
        if path == "/v2/auth/token":
            code = body.get("device_code")
            if (code == "dc" and self.approved) or code == "good-key":
                return httpx.Response(200, json={"access_token": "tok", "expires_in": 43200, "email": "s1@x.in"})
            if code == "dc":
                return httpx.Response(400, json={"error": "authorization_pending"})
            return httpx.Response(400, json={"error": "invalid_grant", "error_description": "Unknown key."})
        if req.headers.get("authorization", "").removeprefix("Bearer ") not in self.valid_tokens:
            return httpx.Response(401, json={"detail": "Token expired."})
        if path == "/v2/me":
            return httpx.Response(200, json={"email": "s1@x.in", "courses": [
                {"course_handle": "c1", "course_name": "Robotics", "role": "instructor", "status": "active"},
                {"course_handle": "c2", "course_name": "Vision", "role": "student", "status": "active"},
                {"course_handle": "c3", "course_name": "Old", "role": "instructor", "status": "removed"}]})
        if path.startswith("/v2/courses/c1/authoring/"):
            task = path.rsplit("/", 1)[1]
            if task == "preview":
                return httpx.Response(200, json={"notebook": {"cells": [], "metadata": {"aita": {"preview": True}}}})
            return httpx.Response(200, json={"task": task, "got": body})
        if path == "/v2/courses/c1/assignments" and method == "POST":
            if body["assignment_id"] == "taken":
                return httpx.Response(409, json={"detail": "'taken' is a project."})
            return httpx.Response(201, json={"assignment_id": body["assignment_id"], "version": 1, "warnings": []})
        if path == "/v2/courses/c1/assignments/lab2" and method == "PATCH":
            self.patched = json.loads(req.content)
            return httpx.Response(200, json={"due_at": self.patched.get("due_at")})
        if path == "/v2/courses/c1/assignments/hw1":
            return httpx.Response(200, json={"title": "Homework 1", "your_role": self.role, "questions": [
                {"id": "q1", "points": 2, "prompt": "DOF?"}, {"id": "q2", "points": 3, "prompt": "Jacobian?"}]})
        if path == "/v2/courses/c1/assignments/hw1/threads":
            return httpx.Response(200, json={"thread_id": f"t-{body.get('question_id') or 'general'}"})
        if path == "/v2/threads/t-q1" and method == "GET":
            return httpx.Response(200, json={"turns": [{"role": "student", "text": "hi"},
                                                       {"role": "tutor", "text": "**hello**"}]})
        if path.startswith("/v2/threads/") and path.endswith("/messages"):
            if body["message"] == "busy":
                return httpx.Response(409, json={"detail": "A reply is still being written."})
            start = {"type": "start"}
            if "workspace" in body:
                start["workspace_rev"] = 1
            lines = [start, {"type": "delta", "text": "Think about "}, {"type": "delta", "text": "rotations."},
                     {"type": "done"}]
            return httpx.Response(200, content="".join(json.dumps(x) + "\n" for x in lines).encode(),
                                  headers={"content-type": "application/x-ndjson"})
        if path == "/v2/courses/c1/assignments/hw1/workspace" and method == "GET":
            return httpx.Response(200, json={"rev": 0, "cells": {}, "order": []})
        if path == "/v2/courses/c1/assignments/hw1/workspace":
            return httpx.Response(200, json={"rev": 1})
        if path == "/v2/courses/c1/assignments/hw1/submissions" and method == "POST":
            self.submission = {"status": "submitted", "attempt": 1, "submitted_at": "2026-12-07T10:00:00Z",
                               "grade": None}
            return httpx.Response(200, json={"attempt": 1, "blank": ["q2"]})
        if path == "/v2/courses/c1/assignments/hw1/regrade-requests" and method == "POST":
            if not (self.submission or {}).get("grade"):
                return httpx.Response(409, json={"detail": "You can ask for a regrade once your grade is released."})
            req = {"id": "r1", "question_id": body["question_id"], "reason": body["reason"], "status": "open"}
            self.submission.setdefault("regrade_requests", []).append(req)
            return httpx.Response(201, json=req)
        if path == "/v2/courses/c1/assignments/hw1/submissions/me":
            if self.submission is None:
                return httpx.Response(404, json={"detail": "No submission."})
            return httpx.Response(200, json=self.submission)
        return httpx.Response(404, json={"detail": f"no route {method} {path}"})


@pytest.fixture
def jp_server_config():
    return {"ServerApp": {"jpserver_extensions": {"jupyterlab_aita": True}}}


@pytest.fixture
def fake(jp_serverapp, tmp_path, monkeypatch):
    monkeypatch.setenv("AITA_CREDENTIALS", str(tmp_path / "credentials.json"))
    for k in ("AITA_TOKEN", "AITA_SERVER", "AITA_COURSE", "AITA_ASSIGNMENT"):
        monkeypatch.delenv(k, raising=False)
    f = FakeAita()
    jp_serverapp.web_app.settings["aita_state"] = State(http=httpx.Client(transport=httpx.MockTransport(f)))
    return f


@pytest.fixture
def post(jp_fetch):
    async def go(route: str, **body):
        r = await jp_fetch("aita", route, method="POST", body=json.dumps({"metadata": META, **body}))
        return json.loads(r.body) if r.headers.get("Content-Type", "").startswith("application/json") \
            else r.body.decode()
    return go


async def fails(post, route, **body) -> tuple[int, dict]:
    with pytest.raises(HTTPClientError) as e:
        await post(route, **body)
    return e.value.code, json.loads(e.value.response.body)


def stamped_nb(answer="Six."):
    def cell(item, role, src, ctype="markdown"):
        c = {"cell_type": ctype, "metadata": {"aita": {"item_id": item, "role": role, "cell_id": f"{item}-{role}"}},
             "source": src}
        if ctype == "code":
            c.update(outputs=[], execution_count=None)
        return c
    return {"nbformat": 4, "nbformat_minor": 5, "metadata": {"aita": META}, "cells": [
        cell("_preamble", "instruction", "Rigid bodies"),
        cell("q1", "prompt", "DOF?"), cell("q1", "answer", answer),
        {"cell_type": "code", "metadata": {}, "source": "x = 1", "outputs": [], "execution_count": None},
        cell("q2", "prompt", "Jacobian?"), cell("q2", "answer", "YOUR ANSWER HERE")]}


# -- sign-in ------------------------------------------------------------------------


async def test_status_resolves_target_and_reports_signed_out(fake, post):
    r = await post("status")
    assert r == {"target": {"server": SERVER, "course": "c1", "assignment": "hw1"}, "signed_in": False, "user": ""}


async def test_settings_fill_in_what_the_notebook_does_not_say(fake, jp_fetch, monkeypatch):
    monkeypatch.setenv("AITA_ASSIGNMENT", "hw9")
    r = await jp_fetch("aita", "status", method="POST", body=json.dumps(
        {"metadata": {"course_handle": "c1"}, "target": {"server": SERVER + "/", "course": "other"}}))
    assert json.loads(r.body)["target"] == {"server": SERVER, "course": "c1", "assignment": "hw9"}


async def test_missing_target_says_why(fake, jp_fetch):
    r = json.loads((await jp_fetch("aita", "status", method="POST", body=json.dumps({"metadata": {}}))).body)
    assert r["target"] is None and r["signed_in"] is False
    assert "not downloaded from AI-TA" in r["missing"]


async def test_device_sign_in_then_status_and_sign_out(fake, post):
    start = await post("signin", action="start")
    assert start["user_code"] == "WXYZ-1234" and start["verification_uri_complete"].endswith("code=WXYZ-1234")
    assert fake.sent[0] == ("/v2/auth/device", {"client": "aita-client (jupyterlab)"})
    assert (await post("signin", action="poll"))["pending"] is True
    fake.approved = True
    assert await post("signin", action="poll") == {"pending": False, "user": "s1@x.in"}
    assert await post("status") == {"target": {"server": SERVER, "course": "c1", "assignment": "hw1"},
                                     "signed_in": True, "user": "s1@x.in"}
    # The flow is finished: polling again is an error, not a second token.
    assert (await fails(post, "signin", action="poll"))[0] == 400
    await post("signin", action="signout")
    assert (await post("status"))["signed_in"] is False


async def test_connect_key_and_shared_token_cache(fake, post, tmp_path):
    code, body = await fails(post, "signin", action="key", key="bad-key")
    assert code == 400 and body["message"] == "Unknown key."
    assert await post("signin", action="key", key=" good-key ") == {"user": "s1@x.in"}
    # The same cache aita.panel() reads.
    assert "tok" in (tmp_path / "credentials.json").read_text()


async def test_expired_token_signs_out(fake, post):
    await post("signin", action="key", key="good-key")
    fake.valid_tokens.clear()
    code, body = await fails(post, "assignment")
    assert (code, body["upstream_status"]) == (401, 401)
    assert (await post("status"))["signed_in"] is False


async def test_the_panel_names_itself_and_an_old_one_is_told_to_upgrade(fake, post):
    from jupyterlab_aita import __version__

    await post("signin", action="key", key="good-key")
    assert f"jupyterlab-aita/{__version__}" in fake.client_headers[-1]
    assert fake.client_headers[-1].startswith("aita-client/")
    fake.min_panel = "0.9.0"
    code, body = await fails(post, "status")
    assert code == 426 and "pip install -U jupyterlab-aita" in body["message"]
    code, body = await fails(post, "signin", action="start")
    assert code == 426 and "restart JupyterLab" in body["message"]


async def test_status_with_a_token_the_server_no_longer_accepts(fake, post):
    await post("signin", action="key", key="good-key")
    fake.valid_tokens.clear()
    assert (await post("status"))["signed_in"] is False


# -- the assignment and conversations --------------------------------------------------


async def test_assignment_history_grade(fake, post):
    await post("signin", action="key", key="good-key")
    a = await post("assignment")
    assert a["title"] == "Homework 1" and [q["id"] for q in a["questions"]] == ["q1", "q2"]
    assert a["schedule"] == ""                                   # a lab without dates
    assert a["staff_note"] == ""                                 # a student
    # Signing in again as someone else drops what the first account was shown.
    await post("signin", action="signout")
    fake.role = "instructor"
    await post("signin", action="key", key="good-key")
    assert "staff test" in (await post("assignment"))["staff_note"]
    assert (await post("history", question_id="q1"))["turns"][1] == {"role": "tutor", "text": "**hello**"}
    assert await post("grade") == {"submission": None}


async def test_ask_streams_ndjson_with_workspace_sync(fake, post):
    await post("signin", action="key", key="good-key")
    text = await post("ask", question_id="q1", message="Is this right?", notebook=stamped_nb())
    events = [json.loads(line) for line in text.splitlines()]
    assert [e["type"] for e in events] == ["start", "delta", "delta", "done"]
    assert "".join(e.get("text", "") for e in events) == "Think about rotations."
    path, body = fake.sent[-1]
    assert path == "/v2/threads/t-q1/messages" and body["client"] == "jupyterlab"
    assert body["workspace"]["base_rev"] == 0
    assert {c["cell_id"] for c in body["workspace"]["cells"]} >= {"q1-answer"}
    # Second message: nothing changed, so nothing is resent.
    await post("ask", question_id="q1", message="And now?", notebook=stamped_nb())
    assert fake.sent[-1][1]["workspace"] == {"base_rev": 1, "cells": []}


async def test_ask_refusal_is_one_error_line(fake, post):
    await post("signin", action="key", key="good-key")
    text = await post("ask", question_id=None, message="busy", notebook={"cells": [], "metadata": {}})
    assert json.loads(text) == {"type": "error", "status": 409, "detail": "A reply is still being written."}
    code, _ = await fails(post, "ask", question_id=None, message="  ", notebook={})
    assert code == 400


async def test_plain_notebook_is_sent_whole_and_trimmed(fake, post):
    await post("signin", action="key", key="good-key")
    nb = {"nbformat": 4, "nbformat_minor": 5, "metadata": {}, "cells": [
        {"cell_type": "code", "metadata": {}, "source": "print('x')", "execution_count": 1,
         "outputs": [{"output_type": "stream", "name": "stdout", "text": "y" * 50_000}]}]}
    await post("ask", question_id=None, message="Why so long?", notebook=nb)
    sent = fake.sent[-1][1]
    assert fake.sent[-2][1] == {"question_id": None}  # the general thread
    assert "workspace" not in sent
    assert len(sent["notebook"]["cells"][0]["outputs"][0]["text"]) < 25_000


async def test_submit_then_grade(fake, post):
    await post("signin", action="key", key="good-key")
    r = await post("submit", notebook=stamped_nb())
    assert r == {"attempt": 1, "blank": ["q2"]}
    assert fake.sent[-1] == ("/v2/courses/c1/assignments/hw1/submissions",
                             {"client": "jupyterlab", "from_workspace": True})
    assert (await post("grade"))["submission"]["attempt"] == 1


async def test_regrade_request_after_release(fake, post):
    await post("signin", action="key", key="good-key")
    await post("submit", notebook=stamped_nb())
    code, body = await fails(post, "regrade", question_id="q1", reason=" ")
    assert code == 400 and "why the mark" in json.dumps(body)
    code, body = await fails(post, "regrade", question_id="q1", reason="Both parts are there.")
    assert code == 409 and "released" in json.dumps(body)
    fake.submission["grade"] = {"total": 1, "max": 5, "questions": {"q1": {"marks": 1, "max": 2, "feedback": ""}}}
    r = await post("regrade", question_id="q1", reason="Both parts are there.")
    assert r["status"] == "open" and fake.sent[-1] == (
        "/v2/courses/c1/assignments/hw1/regrade-requests", {"question_id": "q1", "reason": "Both parts are there."})
    assert (await post("grade"))["submission"]["regrade_requests"][0]["id"] == "r1"


# -- cell to question ---------------------------------------------------------------


async def test_items_route(fake, post):
    assert (await post("items", notebook=stamped_nb()))["items"] == [
        "_preamble", "q1", "q1", "q1", "q2", "q2"]


def test_item_map_reads_formats_and_tolerates_others():
    legacy = {"cells": [
        {"cell_type": "markdown", "metadata": {}, "source": "Intro"},
        {"cell_type": "markdown", "metadata": {}, "source": "**Q1** (2)\nWhat is 1+1?"},
        {"cell_type": "markdown", "metadata": {}, "source": "##Ans\n2"},
        {"cell_type": "markdown", "metadata": {}, "source": "**Q2** (3)\nWhy?"},
        {"cell_type": "code", "metadata": {}, "source": "##Ans\nprint(1)", "outputs": []}]}
    items = item_map(legacy)
    assert items == ["_preamble", "1", "1", "2", "2"]  # legacy question ids are the numbers
    assert item_map({"cells": [{"cell_type": "code", "metadata": {}, "source": "x"}]}) == [None]
    assert item_map({}) == []


# -- author mode ------------------------------------------------------------------------

LEGACY = {"nbformat": 4, "nbformat_minor": 5, "metadata": {}, "cells": [
    {"cell_type": "markdown", "metadata": {}, "source": "**Q1 (2)**\nDOF?"},
    {"cell_type": "markdown", "metadata": {}, "source": "##Ans\nSix."}]}


async def test_author_status_finds_the_server_and_the_courses_taught(fake, jp_fetch, monkeypatch):
    async def status(**body):
        return json.loads((await jp_fetch("aita", "author", "status", method="POST", body=json.dumps(body))).body)
    assert await status() == {"server": "", "servers": [], "signed_in": False, "user": "", "courses": []}
    monkeypatch.setenv("AITA_SERVER", SERVER + "/")
    assert (await status())["server"] == SERVER
    # Sign in with only the server known (an instructor notebook has no course yet).
    r = await jp_fetch("aita", "signin", method="POST", body=json.dumps({"server": SERVER, "action": "key",
                                                                           "key": "good-key"}))
    assert json.loads(r.body) == {"user": "s1@x.in"}
    monkeypatch.delenv("AITA_SERVER")
    st = await status()                                    # the last server signed in to
    assert st["server"] == SERVER and st["servers"] == [SERVER] and st["signed_in"] is True
    assert st["courses"] == [{"course_handle": "c1", "course_name": "Robotics"}]
    assert (await status(metadata_author={"server": "https://other.test"}))["signed_in"] is False
    fake.valid_tokens.clear()
    assert (await status())["signed_in"] is False


async def test_author_actions(fake, jp_fetch):
    await jp_fetch("aita", "signin", method="POST", body=json.dumps({"server": SERVER, "action": "key", "key": "good-key"}))

    async def act(**body):
        r = await jp_fetch("aita", "author", method="POST",
                           body=json.dumps({"server": SERVER, "course": "c1", "notebook": LEGACY, **body}))
        return json.loads(r.body)
    chk = await act(action="check", assignment_id="lab2")
    assert chk["task"] == "check" and chk["got"]["assignment_id"] == "lab2" and chk["got"]["notebook"]["cells"]
    assert (await act(action="preview"))["notebook"]["metadata"]["aita"]["preview"] is True
    a = await act(action="assist", task="draft", cell_index=1, instruction="another")
    assert a["got"] == {"task": "draft", "notebook": a["got"]["notebook"], "cell_index": 1, "instruction": "another"}
    up = await act(action="upload", assignment_id="lab2", title="Lab 2", kind="quiz", publish=True,
                   due_at="2027-01-20T18:29:00Z")
    assert up["version"] == 1 and up["dates"] == {"due_at": "2027-01-20T18:29:00Z"}
    sent = [b for p, b in fake.sent if p == "/v2/courses/c1/assignments"][-1]
    assert sent["kind"] == "quiz" and sent["publish"] is True and sent["notebook"]["cells"][0]["source"].startswith("**Q1")
    assert fake.patched == {"due_at": "2027-01-20T18:29:00Z"}
    with pytest.raises(HTTPClientError) as e:
        await act(action="upload", assignment_id="taken")
    assert e.value.code == 409 and "project" in json.loads(e.value.response.body)["message"]
    with pytest.raises(HTTPClientError) as e:
        await jp_fetch("aita", "author", method="POST", body=json.dumps({"server": SERVER, "action": "check"}))
    assert e.value.code == 400
