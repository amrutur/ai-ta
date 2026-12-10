"""Thin client for the AI-TA v2 API (ARCHITECTURE §9, §15.2)."""

from __future__ import annotations

import json
from collections.abc import Iterator

import httpx

from aita import version
from aita.errors import AitaError

CLIENT_KINDS = ("jupyterlab", "colab", "jupyter", "vscode", "mcp", "api")


def _detail(r: httpx.Response) -> tuple[str, object]:
    try:
        body = r.json()
    except ValueError:
        return (r.text[:300] or r.reason_phrase), None
    d = body.get("detail", body) if isinstance(body, dict) else body
    if isinstance(d, dict):
        return str(d.get("message") or d.get("error") or d), d
    if isinstance(d, list):  # FastAPI validation errors
        return "; ".join(str(e.get("msg", e)) for e in d if isinstance(e, dict)) or str(d), d
    return str(d), d


class Client:
    """``Client(server, token)``. Pass ``http`` to reuse a connection pool or,
    in tests, an in-process transport."""

    def __init__(self, server: str, token: str, http: httpx.Client | None = None, timeout: float = 120):
        self.server = server.rstrip("/")
        self.token = token
        self.http = http or httpx.Client(timeout=timeout)

    # -- plumbing ---------------------------------------------------------

    def _url(self, path: str) -> str:
        return f"{self.server}/v2{path}"

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self.token}", **version.headers()}

    def request(self, method: str, path: str, **kw) -> object:
        r = self.http.request(method, self._url(path), headers=self._headers(), **kw)
        if r.status_code >= 400:
            msg, body = _detail(r)
            raise AitaError(r.status_code, msg, body)
        return r.json() if r.content else None

    # -- who and what -------------------------------------------------------

    def me(self) -> dict:
        return self.request("GET", "/me")

    def enroll(self, ch: str) -> dict:
        return self.request("POST", f"/courses/{ch}/enroll")

    def assignments(self, ch: str) -> list[dict]:
        return self.request("GET", f"/courses/{ch}/assignments")["assignments"]

    def assignment(self, ch: str, aid: str) -> dict:
        return self.request("GET", f"/courses/{ch}/assignments/{aid}")

    def notebook(self, ch: str, aid: str) -> dict:
        """The stamped student notebook, with ``metadata.aita`` naming the server, course and assignment."""
        return self.request("GET", f"/courses/{ch}/assignments/{aid}/notebook")

    # -- threads ------------------------------------------------------------

    def open_thread(self, ch: str, aid: str, question_id: str | None) -> dict:
        return self.request("POST", f"/courses/{ch}/assignments/{aid}/threads", json={"question_id": question_id})

    def thread(self, tid: str) -> dict:
        return self.request("GET", f"/threads/{tid}")

    def send(self, tid: str, message: str, *, client: str = "api", workspace: dict | None = None,
             notebook: dict | None = None, attachments: list[str] | None = None) -> Iterator[dict]:
        """Post a message and yield the reply's stream events: ``start``,
        ``heartbeat``, ``delta {text}``, then ``done`` or ``error {detail}``.
        Refusals (403, 404, 409, 422, 429, 503, 402) raise :class:`AitaError`
        before any event."""
        body: dict = {"message": message, "client": client}
        if workspace is not None:
            body["workspace"] = workspace
        if notebook is not None:
            body["notebook"] = notebook
        if attachments:
            body["attachments"] = attachments
        with self.http.stream("POST", self._url(f"/threads/{tid}/messages"), headers=self._headers(),
                              json=body) as r:
            if r.status_code >= 400:
                r.read()
                msg, b = _detail(r)
                raise AitaError(r.status_code, msg, b)
            for line in r.iter_lines():
                if line.strip():
                    yield json.loads(line)

    def ask(self, tid: str, message: str, **kw) -> str:
        """:meth:`send`, collected into the reply text."""
        parts = []
        for ev in self.send(tid, message, **kw):
            if ev.get("type") == "delta":
                parts.append(ev.get("text", ""))
            elif ev.get("type") == "error":
                raise AitaError(500, str(ev.get("detail") or "The tutor could not answer."))
        return "".join(parts)

    # -- workspace and submissions -------------------------------------------

    def workspace(self, ch: str, aid: str) -> dict:
        return self.request("GET", f"/courses/{ch}/assignments/{aid}/workspace")

    def sync_workspace(self, ch: str, aid: str, sync: dict) -> dict:
        return self.request("POST", f"/courses/{ch}/assignments/{aid}/workspace", json=sync)

    def submit(self, ch: str, aid: str, *, notebook: dict | None = None, from_workspace: bool = False,
               client: str = "api") -> dict:
        body: dict = {"client": client}
        if from_workspace:
            body["from_workspace"] = True
        else:
            body["notebook"] = notebook
        return self.request("POST", f"/courses/{ch}/assignments/{aid}/submissions", json=body)

    def my_submission(self, ch: str, aid: str) -> dict | None:
        try:
            return self.request("GET", f"/courses/{ch}/assignments/{aid}/submissions/me")
        except AitaError as e:
            if e.status == 404:
                return None
            raise

    def request_regrade(self, ch: str, aid: str, question_id: str, reason: str) -> dict:
        """Ask for a regrade of one question of a released grade, with a reason."""
        return self.request("POST", f"/courses/{ch}/assignments/{aid}/regrade-requests",
                            json={"question_id": question_id, "reason": reason})

    # -- authoring (instructors) ----------------------------------------------

    def upload(self, ch: str, body: dict) -> dict:
        """Upload an instructor notebook as an assignment (``POST …/assignments``)."""
        return self.request("POST", f"/courses/{ch}/assignments", json=body)

    def update_assignment(self, ch: str, aid: str, fields: dict) -> dict:
        return self.request("PATCH", f"/courses/{ch}/assignments/{aid}", json=fields)

    def author_check(self, ch: str, notebook: dict, assignment_id: str | None = None,
                     format: str | None = None) -> dict:
        """How AI-TA reads an instructor notebook: format, questions, warnings. Stores nothing."""
        return self.request("POST", f"/courses/{ch}/authoring/check",
                            json={"notebook": notebook, "assignment_id": assignment_id, "format": format})

    def author_preview(self, ch: str, notebook: dict, format: str | None = None) -> dict:
        """``{"notebook": …}``: what students would get, without solutions. Stores nothing."""
        return self.request("POST", f"/courses/{ch}/authoring/preview", json={"notebook": notebook, "format": format})

    def author_assist(self, ch: str, body: dict) -> dict:
        """The authoring assistant: ``task`` ``draft`` (new cells) or ``check`` (a rubric review)."""
        return self.request("POST", f"/courses/{ch}/authoring/assist", json=body)
