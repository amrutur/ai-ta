"""Unit tests with fake environments: notebook access, workspace diffs, token
cache, v1 shim, and the panel's message handling. The end-to-end tests
against the server are in tests/v2/test_client_e2e.py."""

import json
import sys
import time
import types

import httpx
import pytest
from aita import auth, env
from aita.errors import AitaError
from aita.session import Target, target_from
from aita.workspace import WorkspaceSync, notebook_cells
from aita_format.items import content_sha


def code(src, cid=None, outputs=(), stamp=None):
    c = {"cell_type": "code", "metadata": {}, "source": src, "outputs": list(outputs), "execution_count": 1}
    if cid:
        c["id"] = cid
    if stamp:
        c["metadata"]["aita"] = stamp
    return c


def nb(*cells, meta=None):
    return {"nbformat": 4, "nbformat_minor": 5, "metadata": {"aita": meta or {}}, "cells": list(cells)}


# -- environment --------------------------------------------------------------

class FakeIP:
    def __init__(self, ns=None):
        self.user_ns = ns or {}
        self.events = types.SimpleNamespace(register=lambda *a: None)


def test_kind_detection(monkeypatch):
    monkeypatch.delenv("JPY_SESSION_NAME", raising=False)
    monkeypatch.setenv("VSCODE_PID", "1")            # a VS Code terminal is not a notebook
    monkeypatch.setattr(env, "_ipython", lambda: None)
    assert env.kind() == "api"
    monkeypatch.setattr(env, "_ipython", lambda: FakeIP({"__vsc_ipynb_file__": "/x/a.ipynb"}))
    assert env.kind() == "vscode"
    monkeypatch.setattr(env, "_ipython", lambda: FakeIP())
    monkeypatch.setenv("JPY_SESSION_NAME", "/x/a.ipynb")
    assert env.kind() == "jupyter"
    monkeypatch.setitem(sys.modules, "google.colab", types.ModuleType("google.colab"))
    assert env.kind() == "colab"


def test_reads_the_saved_file_and_reports_staleness(monkeypatch, tmp_path):
    path = tmp_path / "lab.ipynb"
    path.write_text(json.dumps(nb(code("x = 1"))))
    monkeypatch.delitem(sys.modules, "google.colab", raising=False)
    monkeypatch.setattr(env, "_ipython", lambda: FakeIP({"__vsc_ipynb_file__": str(path)}))
    assert env.read_notebook()["cells"][0]["source"] == "x = 1"
    monkeypatch.setattr(env, "_last_run", time.time())
    import os
    os.utime(path, (time.time() - 60, time.time() - 60))
    assert env.stale_seconds() > 50
    monkeypatch.setattr(env, "_ipython", lambda: FakeIP())
    monkeypatch.delenv("JPY_SESSION_NAME", raising=False)
    with pytest.raises(AitaError):
        env.read_notebook()


def test_colab_reads_the_live_notebook_with_retries(monkeypatch):
    calls = []

    def blocking_request(kind, timeout_sec):
        calls.append(kind)
        if len(calls) < 2:
            raise TimeoutError
        return {"ipynb": nb(code("live"))}

    colab = types.ModuleType("google.colab")
    colab._message = types.SimpleNamespace(blocking_request=blocking_request)
    monkeypatch.setitem(sys.modules, "google.colab", colab)
    monkeypatch.setattr(env.time, "sleep", lambda s: None)
    assert env.read_notebook()["cells"][0]["source"] == "live"
    assert calls == ["get_ipynb", "get_ipynb"]


# -- workspace ----------------------------------------------------------------

def test_cells_hash_like_the_server_and_carry_stamps():
    out = {"output_type": "stream", "name": "stdout", "text": "42\n"}
    res = {"output_type": "display_data", "data": {"application/vnd.aita.result+json": {"err": 0.04}}}
    cells = notebook_cells(nb(code("print(42)", "a1", [out, res], {"item_id": "q1", "role": "answer", "cell_id": "a1"}),
                              code("scratch", "a2")))
    a, b = cells
    assert a["item_id"] == "q1" and a["role"] == "answer" and a["results"] == {"err": 0.04}
    assert a["sha256"] == content_sha("print(42)", "42\n", "", {"err": 0.04})
    assert "item_id" not in b and b["cell_id"] == "a2"


def test_duplicate_cell_ids_get_a_new_id():
    cells = notebook_cells(nb(code("x", "c1", stamp={"item_id": "q1", "role": "answer", "cell_id": "c1"}),
                              code("x copy", "c1", stamp={"item_id": "q1", "role": "answer", "cell_id": "c1"})))
    assert [c["cell_id"] for c in cells] == ["c1", "c1-2"] and "item_id" not in cells[1]


class FakeApi:
    def __init__(self, manifest):
        self.manifest = manifest
        self.synced = []
        self.conflict_once = False

    def workspace(self, ch, aid):
        return self.manifest

    def sync_workspace(self, ch, aid, body):
        self.synced.append(body)
        if self.conflict_once:
            self.conflict_once = False
            self.manifest = {**self.manifest, "rev": self.manifest["rev"] + 1}
            raise AitaError(409, "resync", {"error": "resync", "rev": self.manifest["rev"]})
        return {"rev": body["base_rev"] + 1}


def test_diff_sends_changes_removals_and_order_then_recovers_from_409():
    released = code("YOUR ANSWER HERE", "c2", stamp={"item_id": "q1", "role": "answer", "cell_id": "c2"})
    api = FakeApi({"rev": 0, "order": ["c1", "c2", "c3"],
                   "cells": {"c1": {"sha256": content_sha("intro")},
                             "c2": {"sha256": content_sha("YOUR ANSWER HERE")},
                             "c3": {"sha256": content_sha("old")}}})
    ws = WorkspaceSync(api, "c", "a")
    intro = {"cell_type": "markdown", "id": "c1", "metadata": {}, "source": "intro"}
    released["source"] = "answer = 6"
    new = code("scratch", "c9")
    assert ws.push(nb(intro, released, new)) == 1
    body = api.synced[-1]
    assert [c["cell_id"] for c in body["cells"]] == ["c2", "c9"]
    assert body["removed"] == ["c3"] and body["order"] == ["c1", "c2", "c9"]
    assert "_shas" not in body
    # Unchanged notebook: an empty sync; then another device moves the revision.
    ws.push(nb(intro, released, new))
    assert api.synced[-1]["cells"] == [] and "order" not in api.synced[-1]
    api.manifest = {"rev": 5, "order": ["c1", "c2", "c9"],
                    "cells": {"c1": {"sha256": content_sha("intro")}, "c2": {"sha256": "other"},
                              "c9": {"sha256": content_sha("scratch")}}}
    api.conflict_once = True
    released["source"] = "answer = six"
    ws.push(nb(intro, released, new))
    assert [c["cell_id"] for c in api.synced[-1]["cells"]] == ["c2"] and api.synced[-1]["base_rev"] == 6


# -- sign-in ------------------------------------------------------------------

def test_token_cache_per_server(tmp_path, monkeypatch):
    monkeypatch.setenv("AITA_CREDENTIALS", str(tmp_path / "c.json"))
    monkeypatch.delenv("AITA_TOKEN", raising=False)
    auth.save_token("https://a.example/", auth.Token("tok-a", time.time() + 3600, "s@x"))
    auth.save_token("https://b.example", auth.Token("tok-b", time.time() + 10))      # about to expire
    assert auth.load_token("https://a.example").access_token == "tok-a"
    assert auth.load_token("https://b.example") is None
    assert oct((tmp_path / "c.json").stat().st_mode)[-3:] == "600"
    auth.save_token("https://c.example", auth.Token("tok-c", time.time() + 7200))
    assert auth.cached_servers() == ["https://c.example", "https://a.example"]      # valid ones, newest first
    monkeypatch.setenv("AITA_TOKEN", "from-env")
    assert auth.load_token("https://b.example").access_token == "from-env"
    monkeypatch.delenv("AITA_TOKEN")
    auth.forget_token("https://a.example")
    assert auth.load_token("https://a.example") is None


def test_device_flow_handles_pending_slow_down_and_denial(tmp_path, monkeypatch):
    monkeypatch.setenv("AITA_CREDENTIALS", str(tmp_path / "c.json"))
    answers = [{"error": "authorization_pending"}, {"error": "slow_down"},
               {"access_token": "t", "expires_in": 3600, "email": "s@x"}]

    def handler(request):
        if request.url.path.endswith("/device"):
            return httpx.Response(200, json={"device_code": "d", "user_code": "ABCD-EFGH", "interval": 5,
                                             "verification_uri": "https://s/v2/auth/activate", "expires_in": 600})
        a = answers.pop(0)
        return httpx.Response(200 if "access_token" in a else 400, json=a)

    http = httpx.Client(transport=httpx.MockTransport(handler))
    flow = auth.start_device_flow("https://s", http=http)
    slept = []
    tok = flow.poll(sleep=slept.append)
    assert tok.email == "s@x" and slept == [5, 10]
    answers[:] = [{"error": "access_denied", "error_description": "Sign-in was denied."}]
    with pytest.raises(AitaError, match="denied"):
        flow.poll(sleep=lambda s: None)


def test_every_request_names_the_client_and_an_old_one_gets_the_upgrade_message():
    from aita import version
    from aita.api import Client

    version.register("jupyterlab-aita", "0.0.1")
    seen = []

    def handler(request):
        seen.append(request.headers.get("X-AITA-Client"))
        return httpx.Response(426, json={"detail": {"error": "client_too_old",
                                                    "message": "Update: pip install -U jupyterlab-aita"}})

    http = httpx.Client(transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(AitaError, match="pip install -U jupyterlab-aita") as e:
            Client("https://s", "t", http=http).me()
        assert e.value.status == 426
        with pytest.raises(AitaError, match="pip install -U"):
            auth.start_device_flow("https://s", http=http)
        with pytest.raises(AitaError, match="pip install -U"):
            auth.redeem_connect_key("https://s", "KEY", http=http)
    finally:
        version._products.pop("jupyterlab-aita")
    assert seen == [f"aita-client/{version.__version__} jupyterlab-aita/0.0.1"] * 3


# -- target and v1 shim ---------------------------------------------------------

def test_target_from_metadata_arguments_and_environment(monkeypatch):
    for k in ("AITA_SERVER", "AITA_COURSE", "AITA_ASSIGNMENT"):
        monkeypatch.delenv(k, raising=False)
    t = target_from(nb(meta={"server": "https://s/", "course_handle": "c1", "assignment_id": "hw1"}))
    assert (t.server, t.course, t.assignment) == ("https://s", "c1", "hw1")
    assert target_from(nb(), "https://s", "c", "a").course == "c"
    monkeypatch.setenv("AITA_SERVER", "https://env")
    with pytest.raises(AitaError, match="course, assignment"):
        target_from(nb())


def test_v1_course_handle_matches_the_server():
    from aita.compat import _course
    assert _course("iisc", "2025", "cp260") == "iisc2025cp260"
    assert _course("IISc", "Aug_2025", "CP 260!") == "iiscaug-2025cp-260"


# -- panel --------------------------------------------------------------------

class FakeSession:
    target = Target("https://s", "c1", "hw1")
    kind = "colab"

    def __init__(self):
        self.signed_in = True
        self.api = types.SimpleNamespace(me=lambda: {"email": "s@x"})
        self.asked = []

    def try_cached_token(self):
        return True

    def questions(self):
        return [{"id": "q1", "points": 2, "prompt": "How many degrees of freedom?"}]

    def assignment(self):
        return {"kind": "quiz", "tutor": False, "questions": self.questions()}

    def history(self, qid):
        return [{"role": "student", "text": "earlier"}, {"role": "tutor", "text": "reply"}] if qid == "q1" else []

    def notebook(self):
        return nb(code("x"))

    def ask(self, qid, text, nb=None):
        self.asked.append((qid, text, nb is not None))
        yield {"type": "start", "turn": 3}
        yield {"type": "delta", "text": "Think "}
        yield {"type": "delta", "text": "again."}
        yield {"type": "done", "turn": 4}

    def submit(self, nb=None):
        return {"attempt": 1, "blank": ["q2"]}

    def my_submission(self):
        return {"status": "submitted", "attempt": 1, "submitted_at": "now"}

    def sign_out(self):
        self.signed_in = False


def test_panel_signs_in_selects_asks_and_submits(monkeypatch):
    from aita import widget
    monkeypatch.setattr(widget.Panel, "_run", lambda self, fn, *a: fn(*a))   # no worker thread
    s = FakeSession()
    p = widget.Panel(s)
    assert p.state == "ready" and p.user == "s@x"
    assert [q["id"] for q in p.questions] == [widget.GENERAL_ID, "q1"]
    assert p.questions[1]["label"].startswith("q1 (2 pts): How many")
    assert p.schedule == "Quiz: the tutor is off."
    p._on_msg(p, {"type": "select", "qid": "q1"}, [])
    assert [t["text"] for t in p.turns] == ["earlier", "reply"]
    p._on_msg(p, {"type": "send", "text": "is it six?"}, [])
    assert s.asked == [("q1", "is it six?", True)]
    assert p.turns[-1] == {"role": "tutor", "text": "Think again."} and p.state == "ready" and p.streaming == ""
    p._on_msg(p, {"type": "submit"}, [])
    assert "attempt 1" in p.notice and "q2" in p.notice and p.grade["status"] == "submitted"
    p._on_msg(p, {"type": "signout"}, [])
    assert p.state == "signin" and not s.signed_in


def test_panel_shows_regrades_and_sends_a_request(monkeypatch):
    from aita import widget
    monkeypatch.setattr(widget.Panel, "_run", lambda self, fn, *a: fn(*a))
    s = FakeSession()
    reqs = []
    s.my_submission = lambda: {"status": "graded", "attempt": 1, "submitted_at": "now",
                               "grade": {"total": 1, "max": 2, "questions": {"q1": {"marks": 1, "max": 2, "feedback": "Half."}}},
                               "regrade_requests": list(reqs), "regrade_limit": 1}

    def request_regrade(qid, reason):
        reqs.append({"id": "r1", "question_id": qid, "reason": reason, "status": "open", "requested_at": None})
        return reqs[-1]
    s.request_regrade = request_regrade
    p = widget.Panel(s)
    assert p.grade["regrade_limit"] == 1 and p.grade["regrade_requests"] == []
    p._on_msg(p, {"type": "regrade", "qid": "q1", "reason": "  "}, [])          # no reason: nothing sent
    assert reqs == []
    p._on_msg(p, {"type": "regrade", "qid": "q1", "reason": "Both parts are answered."}, [])
    assert reqs[0]["reason"] == "Both parts are answered." and "Regrade request on q1 sent" in p.notice
    assert p.grade["regrade_requests"][0]["status"] == "open"


def test_session_and_api_send_a_regrade_request(monkeypatch):
    from aita.api import Client
    seen = {}
    c = Client("https://s", token="t")
    monkeypatch.setattr(c, "request", lambda method, path, **kw: seen.update(method=method, path=path, **kw) or {"id": "r"})
    c.request_regrade("c1", "hw1", "q1", "Because.")
    assert seen == {"method": "POST", "path": "/courses/c1/assignments/hw1/regrade-requests",
                    "json": {"question_id": "q1", "reason": "Because."}}


def test_panel_methods_do_not_shadow_the_widget_base():
    import anywidget
    from aita import widget
    base = set(dir(anywidget.AnyWidget))
    mine = {n for n, v in vars(widget.Panel).items() if callable(v) and n != "__init__"}
    assert not mine & base


def test_schedule_note(monkeypatch):
    from aita.schedule import note
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    assert note({"kind": "lab", "tutor": True}) == ""
    assert note({"kind": "quiz", "tutor": False, "due_at": "2027-01-20T18:29:00Z", "my_due_at": "2027-01-20T18:29:00Z",
                 "late_policy": {"mode": "refuse"}}) == \
        "Quiz: the tutor is off. Due 20 Jan 2027, 18:29 UTC. Late work is not accepted."
    assert note({"kind": "practice", "tutor": True}) == "Practice: not graded."
    assert note({"kind": "project", "tutor": True}) == "Project: hand in the write-up and repository on the AI-TA web page."
    n = note({"kind": "lab", "tutor": True, "due_at": "2027-01-20T18:29:00Z", "my_due_at": "2027-01-22T18:29:00Z",
              "late_policy": {"mode": "penalty", "penalty_percent_per_day": 10, "cutoff_days": 2}})
    assert n == ("Due 22 Jan 2027, 18:29 UTC (your extension). Late work loses 10% per started day. "
                 "Not accepted after 2 day(s).")


def test_staff_note():
    from aita.schedule import staff_note
    assert staff_note({"your_role": "student"}) == "" and staff_note({}) == ""
    assert staff_note({"your_role": "instructor"}).startswith("You are signed in as an instructor")
    assert "a TA" in staff_note({"your_role": "ta"})


def test_panel_warns_staff_and_marks_their_submission(monkeypatch):
    from aita import widget
    monkeypatch.setattr(widget.Panel, "_run", lambda self, fn, *a: fn(*a))

    class StaffSession(FakeSession):
        def assignment(self):
            return {**super().assignment(), "your_role": "instructor"}

        def submit(self, nb=None):
            return {"attempt": 2, "blank": [], "staff_test": True}

    p = widget.Panel(StaffSession())
    assert "staff test" in p.staff_note
    p._on_msg(p, {"type": "submit"}, [])
    assert "staff test" in p.notice
    p._on_msg(p, {"type": "signout"}, [])
    assert p.staff_note == ""
