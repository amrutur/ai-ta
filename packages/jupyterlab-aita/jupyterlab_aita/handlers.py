"""Jupyter server routes behind the AI-TA side panel (ARCHITECTURE §8.1).

The browser panel never talks to the AI-TA server itself: these routes do,
through :class:`aita.Session`, so JupyterLab shares the token cache, the
workspace sync and the notebook trimming of ``aita-client`` and needs no
CORS on the AI-TA server. All routes live under ``<base_url>/aita/`` and
require the Jupyter login.

Every request names its *target*: the notebook's ``metadata.aita`` (server,
course, assignment), with ``AITA_SERVER`` / ``AITA_COURSE`` /
``AITA_ASSIGNMENT`` and the panel's settings filling gaps. Sessions are kept
per target for the life of the Jupyter server.

Errors from AI-TA come back with the same status and ``{"message",
"upstream_status"}``; a 401 means the token is no longer valid (the panel
shows the sign-in again).
"""

from __future__ import annotations

import asyncio
import json
import os
import time

import httpx
import tornado
from aita import auth
from aita.api import Client
from aita.errors import AitaError
from aita.schedule import note as schedule_note
from aita.schedule import staff_note
from aita.session import Session, Target, target_from
from aita_format import detect_format
from aita_format.cells import unwrap
from aita_format.items import is_stamped, segment, stamp_of
from aita_format.model import Assignment
from jupyter_server.base.handlers import APIHandler
from jupyter_server.utils import url_path_join

CLIENT_KIND = "jupyterlab"


class State:
    """Sessions per target and device sign-ins in progress, per Jupyter server."""

    def __init__(self, http: httpx.Client | None = None):
        self.http = http or httpx.Client(timeout=120)
        self.sessions: dict[tuple[str, str, str], Session] = {}
        self.flows: dict[str, auth.DeviceFlow] = {}

    def session(self, target: Target) -> Session:
        key = (target.server, target.course, target.assignment)
        s = self.sessions.get(key)
        if s is None:
            s = Session(target, client_kind=CLIENT_KIND, read_notebook=_no_notebook, http=self.http)
            self.sessions[key] = s
        if not s.signed_in:
            s.try_cached_token()
        return s

    def signed_out(self, server: str) -> None:
        auth.forget_token(server)
        for (srv, _c, _a), s in self.sessions.items():
            if srv == server:
                s.api = None


def _no_notebook() -> dict:
    raise AitaError(0, "The panel sends the notebook with each request.")


def item_map(nb: dict) -> list[str | None]:
    """The item id of every cell, by position, by the rules the server reads
    answers with: the stamps of a notebook downloaded from AI-TA (a cell
    without a stamp belongs to the item above it), else the format's own
    markers (nbgrader metadata, ``**Q1**`` / ``##Ans``, Otter delimiters).
    None for every cell when the notebook has neither. Positions, not cell
    ids: JupyterLab invents ids for cells of older notebooks."""
    nb = unwrap(nb)
    cells = nb.get("cells") or []
    if is_stamped(nb):
        out: list[str | None] = []
        last = None
        for c in cells:
            st = stamp_of(c)
            last = str(st["item_id"]) if st else last
            out.append(last)
        return out
    fmt = detect_format(nb)
    if fmt is None:
        return [None] * len(cells)
    try:
        segs = segment(nb, Assignment(title="", format=fmt, questions=[]))
    except Exception:  # noqa: BLE001  (a half-edited notebook must not break the panel)
        return [None] * len(cells)
    return [s.item_id for s in segs]


class BaseHandler(APIHandler):
    @property
    def state(self) -> State:
        return self.settings["aita_state"]

    def body(self) -> dict:
        b = self.get_json_body()
        return b if isinstance(b, dict) else {}

    def target(self, b: dict) -> Target:
        """The notebook's ``metadata.aita`` first, then the panel settings
        (``target``), then the ``AITA_*`` environment."""
        meta = {k: v for k, v in (b.get("metadata") or {}).items() if v}
        t = b.get("target") or {}
        server = meta.get("server") or t.get("server")
        course = meta.get("course_handle") or meta.get("course") or t.get("course")
        assignment = meta.get("assignment_id") or meta.get("assignment") or t.get("assignment")
        return target_from(None, server or None, course or None, assignment or None)

    def server_of(self, b: dict) -> str:
        """The AI-TA server: given outright (author mode), else the target's."""
        if b.get("server"):
            return str(b["server"]).strip().rstrip("/")
        return self.target(b).server

    def fail(self, e: AitaError) -> None:
        status = e.status if 400 <= e.status < 500 else 502
        if e.status == 0:
            status = 400
        self.set_status(status)
        self.finish(json.dumps({"message": str(e), "upstream_status": e.status}))

    async def call(self, fn, *args, **kw):
        """Run a blocking aita-client call off the event loop; AitaError
        becomes the response."""
        try:
            return await asyncio.to_thread(fn, *args, **kw)
        except AitaError as e:
            if e.status == 401:
                self._drop_token()
            raise

    def _drop_token(self) -> None:
        try:
            self.state.signed_out(self.server_of(self.body()))
        except AitaError:
            pass


def _handles(fn):
    """Turn AitaError (from the target or from AI-TA) into the response."""
    async def wrapper(self: BaseHandler, *a, **kw):
        try:
            return await fn(self, *a, **kw)
        except AitaError as e:
            self.fail(e)
    wrapper.__name__ = fn.__name__
    return wrapper


class StatusHandler(BaseHandler):
    """POST {target, metadata} -> {target, signed_in, user}. Resolves the
    target and says whether a valid token is cached for its server. A
    notebook that names no course or assignment (and no settings fill them
    in) gets ``target: null`` and the reason in ``missing``: the panel then
    offers author mode."""

    @tornado.web.authenticated
    @_handles
    async def post(self):
        try:
            t = self.target(self.body())
        except AitaError as e:
            if e.status != 0:
                raise
            self.finish(json.dumps({"target": None, "signed_in": False, "user": "", "missing": str(e)}))
            return
        s = self.state.session(t)
        user = ""
        if s.signed_in:
            try:
                user = (await self.call(s._need().me)).get("email", "")
            except AitaError as e:
                if e.status != 401:
                    raise  # a 401 already signed the session out: report it as signed out
        self.finish(json.dumps({"target": t.__dict__, "signed_in": s.signed_in, "user": user}))


class SignInHandler(BaseHandler):
    """POST {target, metadata, action} (or {server, action} in author mode):
    ``start`` begins the device flow and returns the link and code; ``poll``
    checks it once (``pending`` until the user approves); ``key`` redeems a
    connect key; ``cancel`` forgets the flow; ``signout`` forgets the token."""

    @tornado.web.authenticated
    @_handles
    async def post(self):
        b = self.body()
        server = self.server_of(b)
        if not server:
            raise AitaError(400, "Give the AI-TA server's address first.")
        action = b.get("action")
        if action == "start":
            flow = await asyncio.to_thread(auth.start_device_flow, server, f"aita-client ({CLIENT_KIND})",
                                           self.state.http)
            self.state.flows[server] = flow
            self.finish(json.dumps({"verification_uri_complete": flow.verification_uri_complete,
                                    "user_code": flow.user_code, "interval": flow.interval}))
        elif action == "poll":
            flow = self.state.flows.get(server)
            if flow is None:
                raise AitaError(400, "No sign-in in progress. Start again.")
            if time.time() > flow.expires_at:
                self.state.flows.pop(server, None)
                raise AitaError(400, "The sign-in code expired. Start again.")
            try:
                tok = await asyncio.to_thread(flow.poll_once)
            except AitaError:
                self.state.flows.pop(server, None)
                raise
            if tok is None:
                self.finish(json.dumps({"pending": True, "interval": flow.interval}))
                return
            self.state.flows.pop(server, None)
            self._use(server, tok)
            self.finish(json.dumps({"pending": False, "user": tok.email}))
        elif action == "key":
            tok = await asyncio.to_thread(auth.redeem_connect_key, server, str(b.get("key") or ""),
                                          self.state.http)
            self._use(server, tok)
            self.finish(json.dumps({"user": tok.email}))
        elif action == "cancel":
            self.state.flows.pop(server, None)
            self.finish("{}")
        elif action == "signout":
            self.state.flows.pop(server, None)
            self.state.signed_out(server)
            self.finish("{}")
        else:
            raise AitaError(400, f"Unknown action {action!r}.")

    def _use(self, server: str, tok: auth.Token) -> None:
        for (srv, _c, _a), s in self.state.sessions.items():
            if srv == server:
                s.use_token(tok)


class AssignmentHandler(BaseHandler):
    """POST {target, metadata} -> {title, schedule, questions: [{id, points, prompt}]}; ``schedule``
    is the kind and dates as one line (empty for a lab without dates); ``staff_note`` warns
    course staff that what they submit is a staff test (empty for students)."""

    @tornado.web.authenticated
    @_handles
    async def post(self):
        s = self.state.session(self.target(self.body()))
        a = await self.call(s.assignment)
        qs = [{"id": q["id"], "points": q.get("points"), "prompt": q.get("prompt") or ""}
              for q in a.get("questions", [])]
        self.finish(json.dumps({"title": a.get("title") or s.target.assignment, "questions": qs,
                                "schedule": schedule_note(a), "staff_note": staff_note(a)}))


class HistoryHandler(BaseHandler):
    """POST {target, metadata, question_id} -> {turns: [{role, text}]}."""

    @tornado.web.authenticated
    @_handles
    async def post(self):
        b = self.body()
        s = self.state.session(self.target(b))
        turns = await self.call(s.history, b.get("question_id"))
        self.finish(json.dumps({"turns": [{"role": t.get("role"), "text": t.get("text", "")} for t in turns]}))


class ItemsHandler(BaseHandler):
    """POST {notebook} -> {items: [item_id | null per cell]} (see :func:`item_map`).
    Needs no sign-in: it only reads the notebook it is given."""

    @tornado.web.authenticated
    async def post(self):
        nb = self.body().get("notebook") or {}
        self.finish(json.dumps({"items": item_map(nb)}))


class AskHandler(BaseHandler):
    """POST {target, metadata, question_id, message, notebook} -> NDJSON.

    The reply streams as the AI-TA server writes it (``start``,
    ``heartbeat``, ``delta``, ``done`` / ``error``). A refusal before the
    first event is one ``{"type": "error", "status", "detail"}`` line."""

    @tornado.web.authenticated
    @_handles
    async def post(self):
        b = self.body()
        s = self.state.session(self.target(b))
        nb = b.get("notebook")
        qid, message = b.get("question_id"), str(b.get("message") or "").strip()
        if not message:
            raise AitaError(400, "Empty message.")
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue = asyncio.Queue()
        put = lambda ev: loop.call_soon_threadsafe(queue.put_nowait, ev)  # noqa: E731

        def work():
            try:
                for ev in s.ask(qid, message, nb=_trimmed(nb)):
                    put(ev)
            except AitaError as e:
                if e.status == 401:
                    self.state.signed_out(s.target.server)
                put({"type": "error", "status": e.status, "detail": str(e)})
            except Exception as e:  # noqa: BLE001
                put({"type": "error", "status": 0, "detail": f"{type(e).__name__}: {e}"})
            finally:
                put(None)

        self.set_header("Content-Type", "application/x-ndjson")
        self.set_header("Cache-Control", "no-cache")
        self.set_header("X-Accel-Buffering", "no")  # JupyterHub behind nginx: don't buffer the stream
        task = loop.run_in_executor(None, work)
        try:
            while (ev := await queue.get()) is not None:
                self.write(json.dumps(ev) + "\n")
                await self.flush()
        except tornado.iostream.StreamClosedError:
            pass  # the student closed the panel; the server still records the reply
        await task
        self.finish()


class SubmitHandler(BaseHandler):
    """POST {target, metadata, notebook} -> the submission receipt."""

    @tornado.web.authenticated
    @_handles
    async def post(self):
        b = self.body()
        s = self.state.session(self.target(b))
        nb = _trimmed(b.get("notebook"))
        if nb is None:
            raise AitaError(400, "No notebook to submit.")
        self.finish(json.dumps(await self.call(s.submit, nb), default=str))


class GradeHandler(BaseHandler):
    """POST {target, metadata} -> {submission: {...} | null}."""

    @tornado.web.authenticated
    @_handles
    async def post(self):
        s = self.state.session(self.target(self.body()))
        sub = await self.call(s.my_submission)
        self.finish(json.dumps({"submission": sub}, default=str))


class RegradeHandler(BaseHandler):
    """POST {target, metadata, question_id, reason} -> the request, then the
    panel reloads the grade. Allowed only after release, as the server rules."""

    @tornado.web.authenticated
    @_handles
    async def post(self):
        b = self.body()
        qid, reason = str(b.get("question_id") or ""), str(b.get("reason") or "").strip()
        if not qid or not reason:
            raise AitaError(400, "Say which question and why the mark should change.")
        s = self.state.session(self.target(b))
        self.finish(json.dumps(await self.call(s.request_regrade, qid, reason), default=str))


# ---------------------------------------------------------------------------
# Author mode (instructors): the notebook is their own source notebook
# ---------------------------------------------------------------------------

AUTHOR_KEY = "aita_author"   # metadata.aita_author = {server, course_handle, assignment_id}


class AuthorBase(BaseHandler):
    def client(self, server: str) -> Client:
        tok = auth.load_token(server)
        if tok is None:
            raise AitaError(401, "Sign in first.")
        return Client(server, tok.access_token, http=self.state.http)

    async def author_call(self, server: str, fn, *args, **kw):
        try:
            return await asyncio.to_thread(fn, *args, **kw)
        except AitaError as e:
            if e.status == 401:
                self.state.signed_out(server)
            raise


class AuthorStatusHandler(AuthorBase):
    """POST {server?, metadata_author?, target?} -> {server, servers, signed_in, user, courses}.

    The server comes from the request, the notebook's ``aita_author`` link,
    the panel settings, ``AITA_SERVER``, or the last server signed in to.
    ``courses`` are the ones the user teaches (instructor)."""

    @tornado.web.authenticated
    @_handles
    async def post(self):
        b = self.body()
        cached = auth.cached_servers()
        server = (b.get("server") or (b.get("metadata_author") or {}).get("server")
                  or (b.get("target") or {}).get("server") or os.environ.get("AITA_SERVER")
                  or (cached[0] if cached else "") or "")
        server = str(server).strip().rstrip("/")
        out = {"server": server, "servers": cached, "signed_in": False, "user": "", "courses": []}
        if server and auth.load_token(server) is not None:
            try:
                me = await self.author_call(server, self.client(server).me)
            except AitaError as e:
                if e.status != 401:
                    raise
            else:
                out.update(signed_in=True, user=me.get("email", ""), courses=[
                    {"course_handle": c["course_handle"], "course_name": c.get("course_name") or c["course_handle"]}
                    for c in me.get("courses", []) if c.get("role") == "instructor" and c.get("status") == "active"])
        self.finish(json.dumps(out))


class AuthorHandler(AuthorBase):
    """POST {server, course, action, notebook, ...}: ``check``, ``preview``,
    ``upload`` (assignment_id, title, kind, publish, open_at, due_at) and
    ``assist`` (task, cell_index, instruction)."""

    @tornado.web.authenticated
    @_handles
    async def post(self):
        b = self.body()
        server, ch, action = str(b.get("server") or "").rstrip("/"), str(b.get("course") or ""), b.get("action")
        if not server or not ch:
            raise AitaError(400, "Choose the AI-TA server and the course first.")
        nb = b.get("notebook")
        if not isinstance(nb, dict):
            raise AitaError(400, "No notebook.")
        nb = unwrap(nb)
        c = self.client(server)
        if action == "check":
            out = await self.author_call(server, c.author_check, ch, _trimmed(nb), b.get("assignment_id") or None)
        elif action == "preview":
            out = await self.author_call(server, c.author_preview, ch, nb)
        elif action == "assist":
            body = {"task": b.get("task"), "notebook": _trimmed(nb), "cell_index": b.get("cell_index"),
                    "instruction": str(b.get("instruction") or "")}
            out = await self.author_call(server, c.author_assist, ch, body)
        elif action == "upload":
            aid = str(b.get("assignment_id") or "").strip()
            if not aid:
                raise AitaError(400, "Give the assignment an id.")
            out = await self.author_call(server, c.upload, ch, {
                "assignment_id": aid, "notebook": nb, "title": (b.get("title") or None),
                "publish": bool(b.get("publish")), "kind": b.get("kind") or None})
            dates = {k: b[k] for k in ("open_at", "due_at") if b.get(k)}
            if dates:
                try:
                    out["dates"] = await self.author_call(server, c.update_assignment, ch, aid, dates)
                except AitaError as e:
                    out["dates_error"] = str(e)
        else:
            raise AitaError(400, f"Unknown action {action!r}.")
        self.finish(json.dumps(out, default=str))


def _trimmed(nb) -> dict | None:
    if not isinstance(nb, dict):
        return None
    from aita_format import trim_notebook
    return trim_notebook(unwrap(nb))


ROUTES = [
    ("status", StatusHandler),
    ("signin", SignInHandler),
    ("assignment", AssignmentHandler),
    ("history", HistoryHandler),
    ("items", ItemsHandler),
    ("ask", AskHandler),
    ("submit", SubmitHandler),
    ("grade", GradeHandler),
    ("regrade", RegradeHandler),
    ("author/status", AuthorStatusHandler),
    ("author", AuthorHandler),
]


def setup_handlers(web_app, state: State | None = None) -> None:
    web_app.settings["aita_state"] = state or State()
    base = web_app.settings["base_url"]
    web_app.add_handlers(".*$", [(url_path_join(base, "aita", name), h) for name, h in ROUTES])
