"""Project assignments (ARCHITECTURE §9.5): brief and parts, submission of a
PDF write-up and a GitHub repository, AI review drafts, marks per part."""

import base64
import datetime as dt
import json

import httpx
import pytest

from tests.v2.conftest import bearer, ndjson
from tests.v2.test_threads import AID, CH, PROF, STUD, STUD2, TA
from tests.v2.test_threads import setup as _setup  # noqa: F401  (autouse fixture: course + a notebook assignment)
from v2 import project

PID = "proj"
URL = f"/v2/courses/{CH}/assignments/{PID}"
PDF = b"%PDF-1.4\n1 0 obj << >> endobj\ntrailer << >>\n%%EOF\n"
SHA = "a" * 40
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 32

PARTS = [
    {"id": "code", "title": "Code and results", "points": 50, "guidance": "Runs end to end; results reproduce."},
    {"id": "writeup", "title": "Write-up", "points": 40, "guidance": "Method, results, discussion."},
    {"id": "readme", "title": "README", "points": 10},
]


class FakeGitHub:
    """GitHub's REST API for one repository, through httpx.MockTransport."""

    def __init__(self):
        self.files = {
            "README.md": b"# Lane detection\nRun `python main.py`.",
            "main.py": b"import cv2\nprint('lanes')\n",
            "analysis.ipynb": json.dumps({"cells": [
                {"cell_type": "code", "source": ["x = 1\n", "print(x)"],
                 "outputs": [{"output_type": "stream", "text": ["1\n"]}]}]}).encode(),
            "results/metrics.csv": b"iou,0.81\n",
            "results/lanes.png": PNG,
            ".venv/lib/site.py": b"# not read",
        }
        self.requests: list[str] = []
        self.private = False

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(str(req.url))
        path = req.url.path
        if self.private and "Authorization" not in req.headers:
            return httpx.Response(404, json={"message": "Not Found"})
        if not path.startswith("/repos/stu/lanes/"):
            return httpx.Response(404, json={"message": "Not Found"})
        rest = path[len("/repos/stu/lanes/"):]
        if rest.startswith("commits/"):
            ref = rest[len("commits/"):]
            return httpx.Response(200, json={"sha": SHA}) if ref in ("HEAD", "main") else httpx.Response(422, json={})
        if rest == f"git/trees/{SHA}":
            dirs = sorted({p.rsplit("/", 1)[0] for p in self.files if "/" in p} | {".venv/lib"})
            tree = [{"path": d, "type": "tree"} for d in dirs] + \
                   [{"path": p, "type": "blob", "size": len(b)} for p, b in self.files.items()]
            return httpx.Response(200, json={"sha": SHA, "tree": tree, "truncated": False})
        if rest.startswith("contents/"):
            p = rest[len("contents/"):]
            if p in self.files and req.url.params.get("ref") == SHA:
                return httpx.Response(200, content=self.files[p])
        return httpx.Response(404, json={"message": "Not Found"})


@pytest.fixture
def gh(app):
    fake = FakeGitHub()
    client = project.GitHub(transport=httpx.MockTransport(fake.handler))
    fake.client = client
    app.dependency_overrides[project.get_github] = lambda: client
    return fake


def save(client, who=PROF, **over):
    body = {"title": "Lane detection", "brief": "Find the lanes in **dashcam** video.", "parts": PARTS,
            "publish": True, **over}
    return client.put(f"{URL}/project", headers=bearer(who), json=body)


def submit(client, who=STUD, pdf=PDF, repo="https://github.com/stu/lanes", ref="", outputs="results"):
    files = {"writeup": ("report.pdf", pdf, "application/pdf")} if pdf is not None else None
    return client.post(f"{URL}/project-submissions", headers=bearer(who), files=files,
                       data={"repo_url": repo, "ref": ref, "outputs_dir": outputs})


REVIEW = json.dumps({"overall": "A solid pipeline.", "staff_notes": "Check the IoU by running main.py.",
                     "parts": [{"id": "code", "comments": "main.py runs."},
                               {"id": "writeup", "comments": "Discuss failure cases."}]})


def test_instructor_creates_a_project_and_students_see_the_parts(client, llm):
    r = save(client)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["kind"] == "project" and d["total_points"] == 100 and d["graded"] and d["tutor"]
    assert d["format"] == "project" and d["num_questions"] == 3
    mine = client.get(URL, headers=bearer(STUD)).json()
    assert [p["title"] for p in mine["parts"]] == ["Code and results", "Write-up", "README"]
    assert mine["preamble"].startswith("Find the lanes")
    # No notebook, and no notebook submissions or rubric grading.
    assert client.get(f"{URL}/notebook", headers=bearer(STUD)).status_code == 404
    assert client.post(f"{URL}/submissions", headers=bearer(STUD), json={"notebook": {"cells": []}}).status_code == 409
    assert client.post(f"{URL}/grade", headers=bearer(TA), json={}).status_code == 409
    # Ids don't cross kinds; TAs can't write the project; parts are checked.
    assert client.put(f"/v2/courses/{CH}/assignments/{AID}/project", headers=bearer(PROF),
                      json={"title": "x", "parts": PARTS}).status_code == 409
    assert save(client, who=TA).status_code == 403
    assert save(client, parts=[PARTS[0], PARTS[0]]).status_code == 422
    assert client.patch(URL, headers=bearer(PROF), json={"kind": "lab"}).status_code == 422
    # Saving again keeps the dates and bumps the version.
    due = (dt.datetime.now(dt.UTC) + dt.timedelta(days=5)).isoformat()
    assert client.patch(URL, headers=bearer(PROF), json={"due_at": due}).status_code == 200
    d = save(client, parts=PARTS[:2]).json()
    assert d["version"] == 2 and d["due_at"] and d["total_points"] == 90 and d["kind"] == "project"


def test_submission_pins_the_commit_and_stores_the_writeup(client, gh, blobs, store):
    save(client)
    r = submit(client)
    assert r.status_code == 201, r.text
    p = r.json()["project"]
    assert p["repo"]["commit"] == SHA and p["repo"]["outputs_dir"] == "results" and p["repo"]["outputs"] == 2
    assert p["writeup"]["name"] == "report.pdf" and p["writeup"]["size"] == len(PDF)
    assert any(data == PDF for data, _ in blobs.objects.values())
    # The student and staff can read the write-up; other students can't.
    assert client.get(f"{URL}/submissions/me/writeup", headers=bearer(STUD)).content == PDF
    assert client.get(f"{URL}/submissions/{STUD}/writeup", headers=bearer(TA)).content == PDF
    assert client.get(f"{URL}/submissions/{STUD}/writeup", headers=bearer(STUD2)).status_code == 404
    # A second attempt may keep the write-up; the listing shows the project.
    r = submit(client, pdf=None, repo="git@github.com:stu/lanes.git", ref="main", outputs="./results/")
    assert r.status_code == 201 and r.json()["attempt"] == 2 and r.json()["project"]["writeup"]["name"] == "report.pdf"
    mine = client.get(f"{URL}/submissions/me", headers=bearer(STUD)).json()
    assert mine["project"]["repo"]["ref"] == "main"


@pytest.mark.parametrize(("kw", "status", "words"), [
    ({"pdf": b"<html>not a pdf"}, 415, "must be a PDF"),
    ({"pdf": None}, 422, "Attach your write-up"),
    ({"repo": "https://gitlab.com/stu/lanes"}, 422, "GitHub link"),
    ({"repo": "https://github.com/stu/nope"}, 422, "can't find stu/nope"),
    ({"ref": "dev"}, 422, "at 'dev'"),
    ({"outputs": "plots"}, 422, "no directory 'plots'"),
    ({"outputs": "../etc"}, 422, "inside the repository"),
])
def test_bad_submissions_say_what_to_fix(client, gh, kw, status, words):
    save(client)
    r = submit(client, **kw)
    assert r.status_code == status and words in r.json()["detail"], r.text


def test_private_repositories_need_the_token(client, app, gh):
    save(client)
    gh.private = True
    r = submit(client)
    assert r.status_code == 422 and "read access" in r.json()["detail"]
    app.dependency_overrides[project.get_github] = lambda: project.GitHub(
        token="t", transport=httpx.MockTransport(gh.handler))
    assert submit(client).status_code == 201


def test_writeup_size_limit(client, gh, monkeypatch):
    save(client)
    monkeypatch.setattr(project, "MAX_WRITEUP_MB", 0.00001)
    r = submit(client)
    assert r.status_code == 413 and "MB" in r.json()["detail"]


def test_ai_review_reads_the_repo_and_writeup_but_gives_no_marks(client, gh, llm):
    save(client)
    submit(client)
    llm.grade_reply = REVIEW
    r = client.post(f"{URL}/reviews", headers=bearer(TA), json={})
    events = ndjson(r)
    assert events[-1]["type"] == "done" and events[-1]["reviewed"] == [{"student": STUD, "error": None}]
    call = llm.generate_calls[-1]
    assert call["schema"] == project.REVIEW_SCHEMA and "Do not give marks" in call["system"]
    parts = call["messages"][0].parts
    text = parts[0]["text"]
    for needle in ("Find the lanes", "id code: Code and results (50 points)", "File README.md", "Run `python main.py`",
                   "File main.py", "# [code cell]\nx = 1", "Output file results/metrics.csv", "iou,0.81"):
        assert needle in text, needle
    assert "site.py" not in text                                         # virtual environments are skipped
    assert parts[1]["file_data"]["mime_type"] == "application/pdf" and parts[1]["file_data"]["file_uri"].startswith("gs://")
    assert {"inline_data": {"mime_type": "image/png", "data": base64.b64encode(PNG).decode()}} in parts
    # Staff see the draft; students never do, and there is still no grade.
    s = client.get(f"{URL}/submissions/{STUD}", headers=bearer(TA)).json()
    assert s["review"]["parts"] == {"code": "main.py runs.", "writeup": "Discuss failure cases.", "readme": ""}
    assert s["review"]["staff_notes"].startswith("Check the IoU") and "grade" not in s
    assert "review" not in client.get(f"{URL}/submissions/me", headers=bearer(STUD)).json()
    rows = client.get(f"{URL}/submissions", headers=bearer(TA)).json()["submissions"]
    assert rows[0]["review"] == "current" and "total" not in rows[0] and rows[0]["repo"] == "stu/lanes"
    # A second run skips current reviews; a new attempt makes the review old.
    n = len(llm.generate_calls)
    ndjson(client.post(f"{URL}/reviews", headers=bearer(TA), json={}))
    assert len(llm.generate_calls) == n
    submit(client, pdf=None)
    assert client.get(f"{URL}/submissions", headers=bearer(TA)).json()["submissions"][0]["review"] == "old"


def test_review_failure_is_recorded(client, gh, llm):
    save(client)
    submit(client)
    llm.grade_reply = "not json"
    events = ndjson(client.post(f"{URL}/reviews", headers=bearer(TA), json={}))
    assert events[-1]["reviewed"][0]["error"]
    assert client.get(f"{URL}/submissions", headers=bearer(TA)).json()["submissions"][0]["review"] == "error"


def test_staff_mark_each_part_with_the_late_penalty_and_release(client, gh):
    save(client)
    client.patch(URL, headers=bearer(PROF), json={
        "due_at": (dt.datetime.now(dt.UTC) - dt.timedelta(hours=3)).isoformat(),
        "late_policy": {"mode": "penalty", "penalty_percent_per_day": 10}})
    assert submit(client).json()["late"]["penalty_percent"] == 10
    marks = {"code": {"marks": 45, "feedback": "Clean."}, "writeup": {"marks": 30, "feedback": "Short."},
             "readme": {"marks": 5}}
    bad = {**marks, "readme": {"marks": 11}}
    assert client.put(f"{URL}/submissions/{STUD}/marks", headers=bearer(TA), json={"parts": bad}).status_code == 422
    r = client.put(f"{URL}/submissions/{STUD}/marks", headers=bearer(TA), json={"parts": {"code": {"marks": 1}}})
    assert r.status_code == 422 and "missing" in r.json()["detail"]
    assert client.put(f"{URL}/submissions/{STUD}/marks", headers=bearer(STUD), json={"parts": marks}).status_code == 403
    r = client.put(f"{URL}/submissions/{STUD}/marks", headers=bearer(TA), json={"parts": marks})
    g = r.json()["grade"]
    assert (g["raw_total"], g["total"], g["max"], g["late_penalty_percent"]) == (80, 72, 100, 10)
    assert "grade" not in client.get(f"{URL}/submissions/me", headers=bearer(STUD)).json()     # not released yet
    assert client.post(f"{URL}/grades/release", headers=bearer(PROF), json={"release": True}).json()["released"] == [STUD]
    mine = client.get(f"{URL}/submissions/me", headers=bearer(STUD)).json()["grade"]
    assert mine["total"] == 72 and mine["questions"]["writeup"] == {"marks": 30, "max": 40, "feedback": "Short."}
    # Changed marks wait for the next release; the student keeps seeing the released ones.
    client.put(f"{URL}/submissions/{STUD}/marks", headers=bearer(TA), json={"parts": {**marks, "readme": {"marks": 10}}})
    assert client.get(f"{URL}/submissions/me", headers=bearer(STUD)).json()["grade"]["questions"]["readme"]["marks"] == 5
    staff = client.get(f"{URL}/submissions/{STUD}", headers=bearer(TA)).json()
    assert staff["changed_since_release"] and [(a["question_id"], a["old"]["marks"], a["new"]["marks"]) for a in staff["audit"]] == [("readme", 5, 10)]
    assert client.post(f"{URL}/grades/release", headers=bearer(PROF), json={"release": True}).json()["released"] == [STUD]
    assert client.get(f"{URL}/submissions/me", headers=bearer(STUD)).json()["grade"]["questions"]["readme"]["marks"] == 10


def test_tutor_guides_on_the_project(client, llm):
    save(client)
    r = client.post(f"{URL}/threads", headers=bearer(STUD), json={"question_id": None})
    tid = r.json()["thread_id"]
    r = client.post(f"/v2/threads/{tid}/messages", headers=bearer(STUD), json={"message": "How do I start?"})
    assert r.status_code == 200
    system = llm.stream_calls[-1]["system"]
    assert "open-ended project" in system and "Part code (50 points): Code and results" in system
    # A thread on one part names the part; there is no answer to look for.
    tid = client.post(f"{URL}/threads", headers=bearer(STUD), json={"question_id": "writeup"}).json()["thread_id"]
    client.post(f"/v2/threads/{tid}/messages", headers=bearer(STUD), json={"message": "Is a page enough?"})
    call = llm.stream_calls[-1]
    assert "asking about the part" in call["system"] and "Write-up" in call["system"]
    assert "Student's answer is" not in call["messages"][-1].plain_text()
