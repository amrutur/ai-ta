"""Staging dry run, part A: the January course's workflow through the API (docs/v2/DRY_RUN.md).

Drives a deployed server with real accounts and the real model, as each role:
the platform admin creates an org, the instructor a course, a student joins
with the join link and asks the tutor through the released aita-client,
submits, and the staff grade, change a mark, release, answer a regrade
request and release again. Every step checks what the next role sees.

    pip install aita-client          # the released client: its version is reported
    python scripts/v2_dry_run.py --server "$STAGING_URL" --tokens ~/.aita-dry-run.json

Sign-in: for each role without a saved token, the script prints a sign-in
link; open it in a browser signed in to that role's Google account (a private
window per account helps), approve, and the script continues. Tokens are saved
to --tokens (mode 600; keep it out of the repo) so a rerun needs no sign-in
until they expire. Roles: admin (the platform admin, ADMIN_EMAIL), instructor,
student, and optionally ta. The admin and the instructor may be one account;
the student must be a different one.

Each run makes a new course (dryrun-<time>) in the org --org, so runs do not
collide. Nothing is deleted. Exit status 0 means every step passed.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import sys
import time
from dataclasses import dataclass, field

import httpx

try:
    from aita import auth
    from aita.api import Client
    from aita.errors import AitaError
    from aita.session import Session, target_from
    from aita.version import __version__ as CLIENT_VERSION
except ImportError:  # pragma: no cover
    sys.exit("Install the client first: pip install aita-client")

ROLES = ("admin", "instructor", "ta", "student")
AID = "lab1"


def md(src: str, **nbg) -> dict:
    c = {"cell_type": "markdown", "metadata": {}, "source": src}
    if nbg:
        c["metadata"]["nbgrader"] = {"schema_version": 3, **nbg}
    return c


# A small nbgrader lab: two questions the model can grade unambiguously.
NOTEBOOK = {"nbformat": 4, "nbformat_minor": 5, "metadata": {}, "cells": [
    md("# Lab 1: rigid bodies (dry run)"),
    md("**Q1.** How many degrees of freedom does a free rigid body in 3D space have? Name them."),
    md("Six: three translations (x, y, z) and three rotations (roll, pitch, yaw).",
       grade_id="dof", solution=True, grade=True, points=2),
    md("**Q2.** What does the manipulator Jacobian relate?"),
    md("It maps joint velocities to the end-effector's linear and angular velocity.",
       grade_id="jac", solution=True, grade=True, points=3),
]}
ANSWERS = {"dof": "Six: three translations along x, y, z and three rotations about x, y, z.",
           "jac": "It relates joint velocities to the end-effector velocity (linear and angular)."}


class Failed(Exception):
    pass


@dataclass
class Run:
    server: str
    tokens: dict[str, str]
    http: httpx.Client | None = None
    org: str = "dryrun"
    stamp: str = field(default_factory=lambda: dt.datetime.now(dt.UTC).strftime("%m%d%H%M"))
    emails: dict[str, str] = field(default_factory=dict)
    out: list[tuple[str, bool, str]] = field(default_factory=list)

    # -- plumbing ---------------------------------------------------------
    def api(self, role: str) -> Client:
        return Client(self.server, self.tokens[role], http=self.http, timeout=300)

    def call(self, role: str, method: str, path: str, **kw):
        return self.api(role).request(method, path, **kw)

    def staff(self, decider: bool = False) -> str:
        return "ta" if decider and "ta" in self.tokens else "instructor"

    def step(self, name: str, fn) -> object:
        t = time.monotonic()
        try:
            res = fn()
        except (Failed, AitaError, httpx.HTTPError, KeyError, AssertionError) as e:
            self.out.append((name, False, f"{type(e).__name__}: {e}"))
            print(f"FAIL  {name}: {type(e).__name__}: {e}", flush=True)
            raise Failed(name) from e
        note = res if isinstance(res, str) else ""
        self.out.append((name, True, note))
        print(f"ok    {name} ({time.monotonic() - t:.1f}s){'  ' + note if note else ''}", flush=True)
        return res

    # -- the workflow -----------------------------------------------------
    def run(self) -> dict:
        self.step("server is up and has v2", self.check_server)
        self.step("each token signs in as a different person", self.check_identities)
        self.step("admin: org exists and is active", self.ensure_org)
        if self.emails["instructor"] != self.emails["admin"]:
            self.step("admin: instructor added to the org", lambda: self.call(
                "admin", "PUT", f"/orgs/{self.org}/members/{self.emails['instructor']}",
                json={"role": "instructor", "status": "active"}) and None)
        h = self.step("instructor: create the course", self.create_course)
        code = self.step("instructor: turn on the join link",
                         lambda: self.call("instructor", "POST", f"/courses/{h}/join-link", json={"enabled": True})["code"])
        self.step("student: join with the link (pending)", lambda: self.expect(
            self.call("student", "POST", f"/courses/{h}/enroll", json={"code": code}), status="pending"))
        self.step("instructor: approve the student", lambda: self.call(
            "instructor", "PUT", f"/courses/{h}/members/{self.emails['student']}",
            json={"role": "student", "status": "active"}) and None)
        if "ta" in self.tokens:
            self.step("instructor: add the TA", lambda: self.call(
                "instructor", "PUT", f"/courses/{h}/members/{self.emails['ta']}",
                json={"role": "ta", "status": "active"}) and None)
        self.step("instructor: upload and publish the lab", lambda: self.upload(h))
        nb = self.step("student: download the lab", lambda: self.download(h))
        self.step("student: ask the tutor (real model, streamed)", lambda: self.ask(nb))
        self.step("student: submit", lambda: self.submit(nb))
        self.step("instructor: try the lab; it is a staff test", lambda: self.staff_test(h, nb))
        self.step("staff: grade with the AI (real model)", lambda: self.grade(h))
        self.step("instructor: change one mark", lambda: self.change_mark(h))
        self.step("instructor: release; student sees the grade", lambda: self.release(h))
        rid = self.step("student: ask for a regrade (and only once)", lambda: self.request_regrade(nb))
        self.step("staff: answer the request; student still sees the released mark",
                  lambda: self.decide(h, rid))
        self.step("instructor: release again; student sees the new mark", lambda: self.release_again(h))
        return {"course_handle": h, "console": f"{self.server}/console/courses/{h}"}

    def expect(self, got: dict, **want) -> None:
        for k, v in want.items():
            if got.get(k) != v:
                raise Failed(f"{k}={got.get(k)!r}, expected {v!r}")

    def check_server(self) -> str:
        v = self.call("student", "GET", "/version")
        return f"api {v.get('api')}, min clients {v.get('min_clients')}, this client {CLIENT_VERSION}"

    def check_identities(self) -> str:
        for role in self.tokens:
            self.emails[role] = self.api(role).me()["email"]
        people = {r: e for r, e in self.emails.items()}
        others = [e for r, e in people.items() if r != "student"]
        if people["student"] in others:
            raise Failed("the student must be a different account from the staff")
        if "ta" in people and people["ta"] in (people["instructor"], people["admin"]):
            raise Failed("the TA must be a different account from the instructor")
        return ", ".join(f"{r}={e}" for r, e in people.items())

    def ensure_org(self) -> str:
        try:
            self.call("admin", "POST", "/orgs", json={"org_id": self.org, "name": "Dry run org"})
            made = "created"
        except AitaError as e:
            if e.status != 409:
                raise
            made = "exists"
        org = self.call("admin", "GET", f"/orgs/{self.org}")
        if org.get("status") != "active":
            self.call("admin", "PATCH", f"/platform/orgs/{self.org}", json={"status": "active"})
        return f"{self.org} ({made})"

    def create_course(self) -> str:
        c = self.call("instructor", "POST", f"/orgs/{self.org}/courses", json={
            "term_id": "test", "course_id": f"dr{self.stamp}", "course_name": f"Dry run {self.stamp}",
            "course_topics": "rigid body kinematics, Jacobians", "enrollment_mode": "approval"})
        return c["course_handle"]

    def upload(self, h: str) -> str:
        r = self.api("instructor").upload(h, {"assignment_id": AID, "notebook": NOTEBOOK, "publish": True,
                                               "kind": "lab", "title": "Lab 1 (dry run)"})
        a = self.api("student").assignment(h, AID)
        qs = [q["id"] for q in a.get("questions", [])] or list(r.get("questions") or [])
        return f"questions {qs}"

    def download(self, h: str) -> dict:
        nb = self.api("student").notebook(h, AID)
        meta = nb["metadata"].get("aita") or {}
        if meta.get("course") not in (h, None) and meta.get("course_handle") not in (h, None):
            raise Failed(f"notebook stamped for {meta}")
        for c in nb["cells"]:
            a = (c["metadata"].get("aita") or {})
            if a.get("role") == "answer" and a.get("item_id") in ANSWERS:
                c["source"] = ANSWERS[a["item_id"]]
        return nb

    def session(self, nb: dict) -> Session:
        return Session(target_from(nb), self.tokens["student"], client_kind="jupyter",
                       read_notebook=lambda: nb, http=self.http)

    def ask(self, nb: dict) -> str:
        s = self.session(nb)
        events = list(s.ask("dof", "Is my answer complete? Do not give me the answer."))
        text = "".join(e.get("text", "") for e in events if e["type"] == "delta")
        if events[-1]["type"] != "done" or not text.strip():
            raise Failed(f"no tutor reply: {events[-3:]}")
        if [t["role"] for t in s.history("dof")][-2:] != ["student", "tutor"]:
            raise Failed("the turn is not in the history")
        return f"{len(text)} chars: {text[:70].strip()!r}..."

    def submit(self, nb: dict) -> str:
        out = self.session(nb).submit()
        if set(out["answered"]) != set(ANSWERS):
            raise Failed(f"answered {out['answered']}, blank {out.get('blank')}")
        return f"attempt {out['attempt']}"

    def grade(self, h: str) -> str:
        base = f"/courses/{h}/assignments/{AID}"
        tok = self.tokens[self.staff(decider=True)]
        http = self.http or httpx.Client(timeout=600)
        # NDJSON progress, so not through Client.request (which parses one JSON body).
        r = http.post(f"{self.server}/v2{base}/grade", json={}, headers={"Authorization": f"Bearer {tok}"})
        if r.status_code != 200:
            raise Failed(f"{r.status_code} {r.text[:300]}")
        lines = [json.loads(x) for x in r.text.splitlines() if x.strip()]
        done = lines[-1]
        mine = [x for x in done.get("graded", []) if x["student"] == self.emails["student"]]
        if done.get("type") != "done" or len(mine) != 1:
            raise Failed(f"grading did not finish: {lines[-3:]}")
        g = mine[0]
        if g["errors"]:
            raise Failed(f"errors on {g['errors']}")
        row = self.row(h)
        self.expect(row, grade_review="ai", released=False)
        return f"{g['total']:g}/{g['max']:g}"

    def change_mark(self, h: str) -> str:
        base = f"/courses/{h}/assignments/{AID}"
        stud = self.emails["student"]
        self.call("instructor", "PUT", f"{base}/submissions/{stud}/grade/questions/jac",
                  json={"marks": 2.5, "reason": "dry run: half a mark off for not naming angular velocity"})
        sub = self.call("instructor", "GET", f"{base}/submissions/{stud}")
        if sub["grade"]["questions"]["jac"]["marks"] != 2.5 or not sub["audit"]:
            raise Failed("the change is not on the grade or in the audit")
        return f"total now {sub['grade']['total']:g}; audit {len(sub['audit'])} entr{'y' if len(sub['audit']) == 1 else 'ies'}"

    def row(self, h: str, who: str = "student") -> dict:
        rows = self.call("instructor", "GET", f"/courses/{h}/assignments/{AID}/submissions")["submissions"]
        return next(r for r in rows if r["student"] == self.emails[who])

    def staff_test(self, h: str, nb: dict) -> str:
        """Staff may try the lab; theirs is a staff test, kept apart from the students'."""
        a = self.call("instructor", "GET", f"/courses/{h}/assignments/{AID}")
        self.expect(a, your_role="instructor")
        out = self.call("instructor", "POST", f"/courses/{h}/assignments/{AID}/submissions",
                        json={"notebook": nb, "client": "api"})
        self.expect(out, staff_test=True)
        self.expect(self.row(h, "instructor"), staff_test=True)
        self.expect(self.row(h), staff_test=False)
        return "flagged; listed apart from the student"

    def release(self, h: str) -> str:
        r = self.call("instructor", "POST", f"/courses/{h}/assignments/{AID}/grades/release", json={"release": True})
        if r.get("released") != [self.emails["student"]]:
            raise Failed(f"released {r.get('released')}: the staff test must be left out")
        mine = self.call("student", "GET", f"/courses/{h}/assignments/{AID}/submissions/me")
        g = mine.get("grade")
        if not g or g["questions"]["jac"]["marks"] != 2.5:
            raise Failed(f"student sees {g}")
        return f"student sees {g['total']:g}/{g['max']:g}; regrade limit {mine.get('regrade_limit')}"

    def request_regrade(self, nb: dict) -> str:
        s = self.session(nb)
        r = s.request_regrade("jac", "I did say angular velocity: 'linear and angular'. Please look again.")
        if r["status"] != "open":
            raise Failed(f"status {r['status']}")
        try:
            s.request_regrade("jac", "Asking again on the same question, which should be refused.")
        except AitaError as e:
            if e.status not in (409, 429):
                raise
        else:
            raise Failed("a second request on the same question was accepted")
        return r["id"]

    def decide(self, h: str, rid: str) -> str:
        who = self.staff(decider=True)
        q = self.call(who, "GET", f"/courses/{h}/regrade-requests?status=open")["requests"]
        if rid not in [x["id"] for x in q]:
            raise Failed(f"request {rid} not in the open queue")
        self.call(who, "POST", f"/courses/{h}/regrade-requests/{rid}",
                  json={"decision": "accept", "marks": 3, "note": "You are right; full marks."})
        mine = self.call("student", "GET", f"/courses/{h}/assignments/{AID}/submissions/me")
        if mine["grade"]["questions"]["jac"]["marks"] != 2.5:
            raise Failed("the accepted mark reached the student before release")
        req = next(x for x in mine["regrade_requests"] if x["id"] == rid)
        self.expect(req, status="accepted")
        self.expect(self.row(h), changed_since_release=True)
        return f"decided by {who}; student sees the note: {req.get('note')!r}"

    def release_again(self, h: str) -> str:
        self.call("instructor", "POST", f"/courses/{h}/assignments/{AID}/grades/release", json={"release": True})
        g = self.call("student", "GET", f"/courses/{h}/assignments/{AID}/submissions/me")["grade"]
        if g["questions"]["jac"]["marks"] != 3:
            raise Failed(f"student sees {g['questions']['jac']}")
        return f"student sees {g['total']:g}/{g['max']:g}"


# ---------------------------------------------------------------------------
# Sign-in

def load_tokens(path: pathlib.Path) -> dict[str, str]:
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save_tokens(path: pathlib.Path, tokens: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(tokens, f)


def still_valid(server: str, token: str) -> bool:
    try:
        Client(server, token).me()
        return True
    except AitaError:
        return False


def sign_in(server: str, role: str) -> str:
    """Device-flow sign-in for one role; an expired code is replaced with a new link."""
    while True:
        flow = auth.start_device_flow(server, client=f"dry run ({role})")
        print(f"\nSign in as the {role.upper()}: open this link in a browser signed in to that Google account,"
              f" approve, and wait for 'Connected':\n  {flow.verification_uri_complete}\n", flush=True)
        try:
            tok = flow.poll()
        except AitaError as e:
            if "expired" not in str(e):
                raise
            print("That link expired; here is a new one.", flush=True)
            continue
        auth.forget_token(server)  # keep the student's own client cache out of this
        return tok.access_token


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server", required=True, help="e.g. $STAGING_URL")
    ap.add_argument("--tokens", required=True, type=pathlib.Path, help="where to keep the role tokens (outside the repo)")
    ap.add_argument("--org", default="dryrun", help="org to create or reuse (default dryrun)")
    ap.add_argument("--with-ta", action="store_true", help="also sign in a TA, who grades and answers the regrade")
    ap.add_argument("--same-instructor", action="store_true", help="the admin account is also the instructor")
    a = ap.parse_args()
    server = a.server.rstrip("/")
    if "ai-ta-v2" not in server and "localhost" not in server and "127.0.0.1" not in server:
        print(f"warning: {server} does not look like staging; this creates orgs and courses there.", file=sys.stderr)
        if input("Continue? [y/N] ").strip().lower() != "y":
            return 1
    tokens = load_tokens(a.tokens)
    roles = ["admin", "instructor", "student"] + (["ta"] if a.with_ta else [])
    if a.same_instructor:
        roles.remove("instructor")
    for role in roles:
        if not (tokens.get(role) and still_valid(server, tokens[role])):
            tokens[role] = sign_in(server, role)
            save_tokens(a.tokens, tokens)
    if a.same_instructor:
        tokens["instructor"] = tokens["admin"]
    tokens = {r: tokens[r] for r in ROLES if r in tokens and (r != "ta" or a.with_ta)}
    print(f"\nDry run against {server} with aita-client {CLIENT_VERSION}\n", flush=True)
    run = Run(server, tokens, org=a.org)
    try:
        info = run.run()
    except Failed:
        print(f"\n{sum(ok for _, ok, _ in run.out)} passed, 1 failed. Fix, redeploy, and run again"
              " (a new course is made each run).")
        return 1
    print(f"\nAll {len(run.out)} steps passed.\nCourse: {info['course_handle']}\nConsole: {info['console']}\n"
          "Continue with part B in docs/v2/DRY_RUN.md using this course.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
