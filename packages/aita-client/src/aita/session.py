"""One student's session on one assignment, independent of any UI.

:class:`Session` knows the server, course and assignment (from the notebook's
``metadata.aita``, from arguments, or from ``AITA_SERVER`` / ``AITA_COURSE`` /
``AITA_ASSIGNMENT``), holds the signed-in API client, and implements the
actions every front end offers: ask the tutor about a question (streaming),
submit, and read the released grade.

Stamped notebooks (downloaded from AI-TA) sync incrementally through the
workspace; other notebooks (nbgrader, Otter, v1 Colab links) are sent whole,
trimmed.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from dataclasses import dataclass

import httpx
from aita_format import trim_notebook
from aita_format.cells import unwrap
from aita_format.items import is_stamped

from aita import auth, env
from aita.api import Client
from aita.errors import AitaError
from aita.workspace import WorkspaceSync

GENERAL = None  # question id of the assignment's general thread


@dataclass
class Target:
    server: str
    course: str
    assignment: str


def target_from(nb: dict | None, server: str | None = None, course: str | None = None,
                assignment: str | None = None) -> Target:
    meta = ((unwrap(nb) if nb else {}).get("metadata") or {}).get("aita") or {}
    t = Target(server or meta.get("server") or os.environ.get("AITA_SERVER") or "",
               course or meta.get("course_handle") or meta.get("course") or os.environ.get("AITA_COURSE") or "",
               assignment or meta.get("assignment_id") or meta.get("assignment") or os.environ.get("AITA_ASSIGNMENT")
               or "")
    missing = [k for k in ("server", "course", "assignment") if not getattr(t, k)]
    if missing:
        raise AitaError(0, f"Missing {', '.join(missing)}: this notebook was not downloaded from AI-TA. Pass "
                           f"them, e.g. aita.panel(server=..., course=..., assignment=...).")
    t.server = t.server.rstrip("/")
    return t


class Session:
    def __init__(self, target: Target, token: str | None = None, *, client_kind: str | None = None,
                 read_notebook: Callable[[], dict] = env.read_notebook, http: httpx.Client | None = None):
        self.target = target
        self.kind = client_kind or env.kind()
        self.read_notebook = read_notebook
        self.http = http or httpx.Client(timeout=120)
        self.api: Client | None = Client(target.server, token, http=self.http) if token else None
        self._ws: WorkspaceSync | None = None
        self._threads: dict[str | None, str] = {}
        self._assignment: dict | None = None

    # -- sign-in --------------------------------------------------------------

    @property
    def signed_in(self) -> bool:
        return self.api is not None

    def use_token(self, tok: auth.Token) -> None:
        self.api = Client(self.target.server, tok.access_token, http=self.http)
        # Another account may see the assignment differently (staff see more).
        self._ws, self._threads, self._assignment = None, {}, None

    def try_cached_token(self) -> bool:
        tok = auth.load_token(self.target.server)
        if tok:
            self.use_token(tok)
        return tok is not None

    def start_sign_in(self) -> auth.DeviceFlow:
        return auth.start_device_flow(self.target.server, client=f"aita-client ({self.kind})", http=self.http)

    def connect_key(self, key: str) -> auth.Token:
        tok = auth.redeem_connect_key(self.target.server, key, http=self.http)
        self.use_token(tok)
        return tok

    def sign_out(self) -> None:
        auth.forget_token(self.target.server)
        self.api = None
        self._ws, self._threads, self._assignment = None, {}, None

    def _need(self) -> Client:
        if self.api is None:
            raise AitaError(401, "Sign in first.")
        return self.api

    # -- the assignment -------------------------------------------------------

    def assignment(self) -> dict:
        if self._assignment is None:
            self._assignment = self._need().assignment(self.target.course, self.target.assignment)
        return self._assignment

    def questions(self) -> list[dict]:
        return self.assignment().get("questions", [])

    def thread_id(self, question_id: str | None) -> str:
        if question_id not in self._threads:
            t = self._need().open_thread(self.target.course, self.target.assignment, question_id)
            self._threads[question_id] = t["thread_id"]
        return self._threads[question_id]

    def history(self, question_id: str | None) -> list[dict]:
        """The thread's turns: ``[{role: student|tutor, text, ...}]``."""
        return self._need().thread(self.thread_id(question_id)).get("turns", [])

    # -- notebook -------------------------------------------------------------

    def _notebook(self) -> dict:
        return trim_notebook(unwrap(self.read_notebook()))

    def _workspace(self) -> WorkspaceSync:
        if self._ws is None:
            self._ws = WorkspaceSync(self._need(), self.target.course, self.target.assignment)
        return self._ws

    # -- actions --------------------------------------------------------------

    def notebook(self) -> dict | None:
        """The current notebook, trimmed; None when it cannot be read. Front
        ends call this on the kernel's main thread (Colab answers only there)
        and pass the result to :meth:`ask` / :meth:`submit`."""
        try:
            return self._notebook()
        except AitaError:
            return None

    def ask(self, question_id: str | None, message: str, attachments: list[str] | None = None,
            nb: dict | None = None) -> Iterator[dict]:
        """Send *message* about *question_id* with the notebook (read now
        unless given), and yield the reply's stream events (see
        :meth:`aita.api.Client.send`). Without a readable notebook the tutor
        answers from the last answer it saw."""
        api = self._need()
        tid = self.thread_id(question_id)
        if nb is None:
            nb = self.notebook()
        if nb is not None and is_stamped(nb):
            ws = self._workspace()
            for attempt in (1, 2):
                body = ws.diff(nb)
                try:
                    events = api.send(tid, message, client=self.kind, workspace=ws.wire(body),
                                      attachments=attachments)
                    first = next(events)
                except AitaError as e:
                    if e.status == 409 and isinstance(e.body, dict) and e.body.get("error") == "resync" \
                            and attempt == 1:
                        ws.stale()
                        continue
                    raise
                if first.get("workspace_rev") is not None:
                    ws.acknowledge(body, int(first["workspace_rev"]))
                else:
                    ws.stale()
                yield first
                yield from events
                return
        else:
            yield from api.send(tid, message, client=self.kind, notebook=nb, attachments=attachments)

    def submit(self, nb: dict | None = None) -> dict:
        api = self._need()
        nb = nb if nb is not None else self._notebook()
        if is_stamped(nb):
            self._workspace().push(nb)
            return api.submit(self.target.course, self.target.assignment, from_workspace=True, client=self.kind)
        return api.submit(self.target.course, self.target.assignment, notebook=nb, client=self.kind)

    def my_submission(self) -> dict | None:
        return self._need().my_submission(self.target.course, self.target.assignment)

    def request_regrade(self, question_id: str, reason: str) -> dict:
        """Ask for a regrade of one question once the grade is released."""
        return self._need().request_regrade(self.target.course, self.target.assignment, question_id, reason)
