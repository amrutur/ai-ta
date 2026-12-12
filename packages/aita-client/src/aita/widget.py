"""The tutor panel for Colab, Jupyter and VS Code notebooks (ARCHITECTURE §8.2).

An anywidget: a question selector, the conversation for that question, an
input box, Submit, and the released grade. It signs in with the device flow
(or a pasted LMS connect key) and streams replies as they are written.

Network calls run on a worker thread so the notebook stays usable; the
notebook itself is read on the kernel's main thread first, because Colab
answers ``get_ipynb`` only there.
"""

from __future__ import annotations

import pathlib
import threading
import traceback

import anywidget
import traitlets

from aita import env
from aita.errors import AitaError
from aita.schedule import note as schedule_note
from aita.schedule import staff_note
from aita.session import Session

_STATIC = pathlib.Path(__file__).parent / "static"
GENERAL_ID = "__general__"


def _qlabel(q: dict) -> str:
    pts = q.get("points")
    pts = f" ({pts:g} pts)" if isinstance(pts, (int, float)) else ""
    prompt = " ".join((q.get("prompt") or "").split())
    return f"{q['id']}{pts}" + (f": {prompt[:60]}…" if len(prompt) > 60 else f": {prompt}" if prompt else "")


class Panel(anywidget.AnyWidget):
    _esm = _STATIC / "panel.js"
    _css = _STATIC / "panel.css"

    state = traitlets.Unicode("signin").tag(sync=True)     # signin | waiting | ready | busy
    title = traitlets.Unicode("").tag(sync=True)
    user = traitlets.Unicode("").tag(sync=True)
    signin_url = traitlets.Unicode("").tag(sync=True)
    user_code = traitlets.Unicode("").tag(sync=True)
    questions = traitlets.List([]).tag(sync=True)          # [{id, label}]
    selected = traitlets.Unicode(GENERAL_ID).tag(sync=True)
    turns = traitlets.List([]).tag(sync=True)              # [{role, text}]
    streaming = traitlets.Unicode("").tag(sync=True)
    notice = traitlets.Unicode("").tag(sync=True)
    error = traitlets.Unicode("").tag(sync=True)
    grade = traitlets.Dict({}).tag(sync=True)
    schedule = traitlets.Unicode("").tag(sync=True)        # kind and dates, one line
    staff_note = traitlets.Unicode("").tag(sync=True)      # set when course staff are signed in

    def __init__(self, session: Session, **kw):
        super().__init__(**kw)
        self.session = session
        self.title = f"AI-TA · {session.target.course} · {session.target.assignment}"
        self._cancel_signin = threading.Event()
        self.on_msg(self._on_msg)
        if session.signed_in or session.try_cached_token():
            self._run(self._after_sign_in)

    # -- plumbing ---------------------------------------------------------------

    def _run(self, fn, *args) -> None:
        def go():
            try:
                fn(*args)
            except AitaError as e:
                self.error = str(e)
                if e.status == 401:
                    self.session.sign_out()
                    self.state = "signin"
                elif self.state in ("busy", "waiting"):
                    self.state = "ready" if self.session.signed_in else "signin"
            except Exception as e:  # noqa: BLE001  (show, don't kill the kernel thread)
                self.error = f"{type(e).__name__}: {e}"
                traceback.print_exc()
                if self.state == "busy":
                    self.state = "ready"
        threading.Thread(target=go, daemon=True).start()

    def _on_msg(self, _w, msg, _buffers) -> None:
        kind = msg.get("type")
        self.error = ""
        if kind == "signin":
            self._run(self._device_sign_in)
        elif kind == "cancel_signin":
            self._cancel_signin.set()
        elif kind == "connect_key":
            self._run(self._connect_key, msg.get("key", ""))
        elif kind == "signout":
            self.session.sign_out()
            self.user, self.turns, self.staff_note, self.state = "", [], "", "signin"
        elif kind == "select":
            self.selected = msg.get("qid") or GENERAL_ID
            self._run(self._load_history)
        elif kind == "send" and self.state == "ready":
            text = (msg.get("text") or "").strip()
            if text:
                nb = self.session.notebook()  # main thread (Colab)
                self._stale_notice(nb)
                self.state = "busy"
                self._run(self._ask, text, nb)
        elif kind == "submit" and self.state == "ready":
            nb = self.session.notebook()
            if nb is None:
                self.error = "Could not read the notebook to submit it."
                return
            self.state = "busy"
            self._run(self._submit, nb)
        elif kind == "refresh":
            self._run(self._load_grade)
        elif kind == "regrade" and self.state == "ready":
            qid, reason = msg.get("qid") or "", (msg.get("reason") or "").strip()
            if qid and reason:
                self._run(self._regrade, qid, reason)

    def _stale_notice(self, nb) -> None:
        if nb is None:
            self.notice = "Could not read the notebook; the tutor sees the last answer it was sent."
        elif self.session.kind in ("jupyter", "vscode") and env.stale_seconds() > 0:
            self.notice = "Save the notebook (Ctrl+S) so the tutor sees your latest work."
        else:
            self.notice = ""

    def _qid(self) -> str | None:
        return None if self.selected == GENERAL_ID else self.selected

    # -- actions -----------------------------------------------------------------

    def _device_sign_in(self) -> None:
        self._cancel_signin.clear()
        flow = self.session.start_sign_in()
        self.signin_url, self.user_code, self.state = flow.verification_uri_complete, flow.user_code, "waiting"
        tok = flow.poll(sleep=lambda s: self._cancel_signin.wait(s), cancelled=self._cancel_signin.is_set)
        self.session.use_token(tok)
        self.signin_url = self.user_code = ""
        self._after_sign_in()

    def _connect_key(self, key: str) -> None:
        self.session.connect_key(key)
        self._after_sign_in()

    def _after_sign_in(self) -> None:
        me = self.session.api.me()
        self.user = me.get("email", "")
        self.questions = [{"id": GENERAL_ID, "label": "General"}] + [
            {"id": q["id"], "label": _qlabel(q)} for q in self.session.questions()]
        a = self.session.assignment()
        self.schedule = schedule_note(a)
        self.staff_note = staff_note(a)
        self.state = "ready"
        self._load_history()
        self._load_grade()

    def _load_history(self) -> None:
        self.turns = [{"role": t.get("role"), "text": t.get("text", "")}
                      for t in self.session.history(self._qid())]

    def _ask(self, text: str, nb) -> None:
        self.turns = [*self.turns, {"role": "student", "text": text}]
        self.streaming = ""
        try:
            for ev in self.session.ask(self._qid(), text, nb=nb):
                t = ev.get("type")
                if t == "delta":
                    self.streaming += ev.get("text", "")
                elif t == "done" and ev.get("notice"):
                    self.notice = ev["notice"]
                elif t == "error":
                    self.error = str(ev.get("detail") or "The tutor could not answer.")
            if self.streaming:
                self.turns = [*self.turns, {"role": "tutor", "text": self.streaming}]
        finally:
            self.streaming = ""
            self.state = "ready"

    def _submit(self, nb) -> None:
        try:
            r = self.session.submit(nb)
            blank = r.get("blank") or []
            self.notice = f"Submitted (attempt {r.get('attempt')})." + (
                f" Unanswered: {', '.join(blank)}." if blank else "") + (
                " This is a staff test: it is never released or counted." if r.get("staff_test") else "")
        finally:
            self.state = "ready"
        self._load_grade()

    def _regrade(self, qid: str, reason: str) -> None:
        self.session.request_regrade(qid, reason)
        self.notice = f"Regrade request on {qid} sent. The answer appears here; press refresh to check."
        self._load_grade()

    def _load_grade(self) -> None:
        sub = self.session.my_submission()
        self.grade = {} if sub is None else {
            "status": sub.get("status"), "attempt": sub.get("attempt"), "submitted_at": str(sub.get("submitted_at")),
            **({"total": sub["grade"]["total"], "max": sub["grade"]["max"],
                "questions": sub["grade"].get("questions", {}),
                "regrade_requests": [{k: (str(v) if k.endswith("_at") and v is not None else v) for k, v in r.items()}
                                     for r in sub.get("regrade_requests") or []],
                "regrade_limit": sub.get("regrade_limit") or 0} if sub.get("grade") else {})}
