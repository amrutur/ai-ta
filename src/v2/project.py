"""Project assignments (ARCHITECTURE §9.5).

A project has no notebook. The instructor writes a brief and the parts it is
marked on (``{id, title, points, guidance}``, e.g. *Code and results* and
*Write-up*). A student submits a PDF write-up and a GitHub repository with
their code, markdown and a directory of outputs. The server pins the
repository's commit at submission, so later pushes don't change what is
marked.

The AI does not set marks. On request it drafts review comments per part,
reading the brief, the write-up (the PDF goes to the model as a file), the
repository's markdown and code, and the outputs directory (text files and a
few images). Staff enter the marks and feedback per part; the late penalty
applies as for any graded assignment, and release sends the total to the LMS.

Private repositories need a GitHub token with read access to them in
``AITA_GITHUB_TOKEN`` (a fine-grained token on the course's GitHub
organisation with read-only *Contents* and *Metadata*). Without one, only
public repositories can be submitted.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import posixpath
import re
from dataclasses import dataclass
from urllib.parse import quote

import httpx
from fastapi import HTTPException

from v2 import schedule, usage
from v2.llm import LLM, Message
from v2.store import Store, utcnow

GITHUB_API = "https://api.github.com"
MAX_WRITEUP_MB = 20

# What the reviewer reads from the repository.
_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".ipynb_checkpoints", "venv", ".venv", "env",
              ".mypy_cache", ".pytest_cache", "build", "dist", ".idea", ".vscode"}
_CODE_EXT = {".py", ".ipynb", ".m", ".c", ".cc", ".cpp", ".h", ".hpp", ".js", ".ts", ".jl", ".r", ".sh",
             ".yaml", ".yml", ".toml", ".cfg", ".launch", ".xml", ".cmake"}
_CODE_NAMES = {"requirements.txt", "environment.yml", "cmakelists.txt", "makefile", "dockerfile"}
_TEXT_OUT_EXT = {".txt", ".csv", ".json", ".log", ".md", ".yaml", ".yml", ".tsv"}
_IMAGE_EXT = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
              ".webp": "image/webp"}
LISTING_MAX = 500
FILE_CHARS = 20_000
REPO_CHARS = 150_000
OUTPUT_FILE_CHARS = 5_000
OUTPUT_IMAGES = 8
IMAGE_MAX_BYTES = 2 * 1024 * 1024


# ---------------------------------------------------------------------------
# Parts
# ---------------------------------------------------------------------------

def parts(doc: dict) -> list[dict]:
    return list((doc.get("project") or {}).get("parts") or [])


def assignment_dict(title: str, brief: str, project_parts: list[dict]) -> dict:
    """The ``assignment`` field of a project: each part is a question, so totals,
    tutor threads per part and the LMS grade column work as for notebooks."""
    from aita_format import Assignment, Question
    qs = [Question(id=p["id"], points=float(p["points"]), prompt=f"{p['title']}\n\n{p.get('guidance', '')}".strip())
          for p in project_parts]
    return Assignment(format="project", questions=qs, title=title, preamble=brief).to_dict()


# ---------------------------------------------------------------------------
# GitHub
# ---------------------------------------------------------------------------

_REPO_URL = re.compile(r"^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/.*)?$")
_REPO_SSH = re.compile(r"^git@github\.com:([A-Za-z0-9-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?$")
_REPO_SHORT = re.compile(r"^([A-Za-z0-9-]+)/([A-Za-z0-9_.-]+)$")
_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./-]{0,199}$")


def parse_repo(url: str) -> tuple[str, str]:
    s = (url or "").strip()
    for rx in (_REPO_URL, _REPO_SSH, _REPO_SHORT):
        m = rx.match(s)
        if m and m.group(2) not in (".", ".."):
            return m.group(1), m.group(2)
    raise HTTPException(422, "Give the repository as a GitHub link, e.g. https://github.com/your-org/your-repo.")


def clean_ref(ref: str) -> str:
    ref = (ref or "").strip()
    if ref and (not _REF.match(ref) or ".." in ref):
        raise HTTPException(422, "That is not a branch, tag or commit name.")
    return ref


def clean_dir(path: str) -> str:
    p = (path or "").strip().strip("/")
    p = p[2:] if p.startswith("./") else p
    norm = posixpath.normpath(p) if p else ""
    if not norm or norm == "." or norm.startswith("..") or "\\" in p:
        raise HTTPException(422, "Give the outputs directory as a path inside the repository, e.g. results.")
    return norm


class GitHubError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


@dataclass
class GitHub:
    token: str | None = None
    transport: httpx.AsyncBaseTransport | None = None
    timeout_s: float = 20.0

    def _client(self) -> httpx.AsyncClient:
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                   "User-Agent": "ai-ta"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return httpx.AsyncClient(base_url=GITHUB_API, headers=headers, transport=self.transport,
                                 timeout=self.timeout_s, follow_redirects=True)

    async def _get(self, path: str, raw: bool = False, params: dict | None = None) -> httpx.Response:
        try:
            async with self._client() as c:
                r = await c.get(path, params=params,
                                headers={"Accept": "application/vnd.github.raw"} if raw else None)
        except httpx.HTTPError as e:
            raise GitHubError(502, f"Could not reach GitHub ({type(e).__name__}). Try again.") from None
        if r.status_code in (404, 422):
            raise GitHubError(404, "not found")
        if r.status_code in (401, 403, 429):
            raise GitHubError(503, "GitHub refused AI-TA's request (a rate limit or missing access). "
                                   "Try again in a few minutes; if it keeps happening, tell your instructor.")
        if r.status_code >= 400:
            raise GitHubError(502, f"GitHub answered {r.status_code}. Try again.")
        return r

    async def commit(self, owner: str, name: str, ref: str) -> str:
        r = await self._get(f"/repos/{owner}/{name}/commits/{quote(ref or 'HEAD')}")
        return r.json()["sha"]

    async def tree(self, owner: str, name: str, sha: str) -> tuple[list[dict], bool]:
        r = await self._get(f"/repos/{owner}/{name}/git/trees/{sha}", params={"recursive": "1"})
        d = r.json()
        return [{"path": e["path"], "type": e["type"], "size": e.get("size") or 0} for e in d.get("tree", [])], \
            bool(d.get("truncated"))

    async def file(self, owner: str, name: str, sha: str, path: str) -> bytes:
        r = await self._get(f"/repos/{owner}/{name}/contents/{quote(path)}", raw=True, params={"ref": sha})
        return r.content


def get_github() -> GitHub:
    return GitHub(token=os.environ.get("AITA_GITHUB_TOKEN") or None)


def _not_found(owner: str, name: str, ref: str) -> HTTPException:
    at = f" at '{ref}'" if ref else ""
    return HTTPException(422, f"AI-TA can't find {owner}/{name}{at}. Check the link and the branch. "
                              "If the repository is private, the course's GitHub organisation has to give "
                              "AI-TA read access: ask your instructor.")


async def pin_repo(gh: GitHub, url: str, ref: str, outputs_dir: str) -> dict:
    """Resolve the branch to a commit and check the outputs directory exists there."""
    owner, name = parse_repo(url)
    ref, outputs_dir = clean_ref(ref), clean_dir(outputs_dir)
    try:
        commit = await gh.commit(owner, name, ref)
        entries, _ = await gh.tree(owner, name, commit)
    except GitHubError as e:
        if e.status == 404:
            raise _not_found(owner, name, ref) from None
        raise HTTPException(e.status, str(e)) from None
    dirs = {e["path"] for e in entries if e["type"] == "tree"}
    if outputs_dir not in dirs:
        raise HTTPException(422, f"There is no directory '{outputs_dir}' in {owner}/{name} at commit "
                                 f"{commit[:7]}. Push your outputs, or check the path.")
    files = [e for e in entries if e["type"] == "blob"]
    return {"url": f"https://github.com/{owner}/{name}", "owner": owner, "name": name, "ref": ref,
            "commit": commit, "outputs_dir": outputs_dir, "files": len(files),
            "outputs": sum(1 for e in files if e["path"].startswith(outputs_dir + "/"))}


# ---------------------------------------------------------------------------
# What the reviewer reads
# ---------------------------------------------------------------------------

def _ext(path: str) -> str:
    return posixpath.splitext(path)[1].lower()


def _skipped(path: str) -> bool:
    return any(seg in _SKIP_DIRS for seg in path.split("/")[:-1])


def _cut(s: str, n: int) -> str:
    return s if len(s) <= n else s[:n] + "\n... [truncated]"


def notebook_text(data: bytes) -> str:
    """Cell sources and short text outputs of an .ipynb, without images."""
    try:
        nb = json.loads(data.decode("utf-8", "replace"))
    except ValueError:
        return data.decode("utf-8", "replace")
    out = []
    for c in nb.get("cells", []):
        src = c.get("source", "")
        src = "".join(src) if isinstance(src, list) else str(src)
        out.append(f"# [{c.get('cell_type', 'code')} cell]\n{src}")
        for o in c.get("outputs", []) or []:
            t = o.get("text") or (o.get("data") or {}).get("text/plain") or ""
            t = "".join(t) if isinstance(t, list) else str(t)
            if t.strip():
                out.append("# [output]\n" + _cut(t, 2000))
    return "\n\n".join(out)


def _reading_order(path: str) -> tuple:
    base = posixpath.basename(path).lower()
    return (0 if base.startswith("readme") else 1 if _ext(path) == ".md" else 2, path.count("/"), path)


async def repo_material(gh: GitHub, repo: dict) -> tuple[str, list[dict]]:
    """``(text, image parts)``: the file listing, markdown and code within a
    budget, the outputs directory's text files and a few of its images."""
    owner, name, sha, outd = repo["owner"], repo["name"], repo["commit"], repo["outputs_dir"]
    entries, truncated = await gh.tree(owner, name, sha)
    files = [e for e in entries if e["type"] == "blob" and not _skipped(e["path"])]
    in_out = [e for e in files if e["path"].startswith(outd + "/")]
    rest = [e for e in files if not e["path"].startswith(outd + "/")]
    sem = asyncio.Semaphore(8)

    async def fetch(path: str) -> bytes | None:
        async with sem:
            try:
                return await gh.file(owner, name, sha, path)
            except GitHubError as e:
                logging.warning("GitHub read %s/%s:%s failed: %s", owner, name, path, e)
                return None

    readable = sorted((e for e in rest if _ext(e["path"]) in _CODE_EXT | {".md"}
                       or posixpath.basename(e["path"]).lower() in _CODE_NAMES), key=lambda e: _reading_order(e["path"]))
    picked, budget = [], REPO_CHARS
    for e in readable:
        if budget <= 0:
            break
        if e["size"] > 2_000_000:
            continue
        picked.append(e)
        budget -= min(e["size"], FILE_CHARS)
    out_text = [e for e in in_out if _ext(e["path"]) in _TEXT_OUT_EXT and e["size"] <= 1_000_000][:30]
    out_imgs = [e for e in in_out if _ext(e["path"]) in _IMAGE_EXT and e["size"] <= IMAGE_MAX_BYTES][:OUTPUT_IMAGES]
    data = await asyncio.gather(*(fetch(e["path"]) for e in [*picked, *out_text, *out_imgs]))
    got = dict(zip([e["path"] for e in [*picked, *out_text, *out_imgs]], data, strict=True))

    listing = "\n".join(f"{e['path']} ({e['size']} bytes)" for e in files[:LISTING_MAX])
    if len(files) > LISTING_MAX or truncated:
        listing += f"\n... and more files ({len(files)} listed by GitHub{', truncated' if truncated else ''})"
    sec = [f"{{The repository}} {repo['url']} at commit {sha}; outputs directory: {outd}/\n"
           f"{{Files}}\n{listing}"]
    for e in picked:
        b = got.get(e["path"])
        if b is None:
            continue
        text = notebook_text(b) if _ext(e["path"]) == ".ipynb" else b.decode("utf-8", "replace")
        sec.append(f"{{File {e['path']}}}\n{_cut(text, FILE_CHARS)}")
    skipped = len(readable) - len(picked)
    if skipped > 0:
        sec.append(f"({skipped} more code or markdown files were not included, for length.)")
    if not in_out:
        sec.append(f"{{The outputs directory {outd}/ is empty.}}")
    for e in out_text:
        b = got.get(e["path"])
        if b is not None:
            sec.append(f"{{Output file {e['path']}}}\n{_cut(b.decode('utf-8', 'replace'), OUTPUT_FILE_CHARS)}")
    images = []
    for e in out_imgs:
        b = got.get(e["path"])
        if b:
            images += [{"text": f"{{Output image {e['path']}}}"},
                       {"inline_data": {"mime_type": _IMAGE_EXT[_ext(e["path"])], "data": base64.b64encode(b).decode()}}]
    more = len([e for e in in_out if _ext(e["path"]) in _IMAGE_EXT]) - len(out_imgs)
    if more > 0:
        sec.append(f"({more} more images in the outputs directory were not shown.)")
    return "\n\n".join(sec), images


# ---------------------------------------------------------------------------
# The AI review draft
# ---------------------------------------------------------------------------

REVIEW_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "overall": {"type": "STRING"},
        "parts": {"type": "ARRAY", "items": {
            "type": "OBJECT",
            "properties": {"id": {"type": "STRING"}, "comments": {"type": "STRING"}},
            "required": ["id", "comments"]}},
        "staff_notes": {"type": "STRING"},
    },
    "required": ["overall", "parts", "staff_notes"],
}


def review_system(course: dict) -> str:
    return (
        f"You help the staff of the course {course.get('course_name') or ''} review a student's project. "
        "You get the project brief, the parts it is marked on with what the instructor looks for in each, "
        "the student's write-up (a PDF), and their repository: its file list, markdown and code, and the "
        "outputs directory.\n\n"
        "For each part, write review comments addressed to the student ('you'): what is done well, what is "
        "missing or weak against the part's guidance, and concrete ways to improve. Be specific: name files, "
        "functions, figures and sections of the write-up. Check that the write-up's claims are supported by "
        "the code and the outputs.\n\n"
        "Do not give marks, scores or grades: the staff decide them. Put things only the staff should see in "
        "staff_notes: claims to verify by running the code, results the code doesn't seem to produce, parts "
        "you could not judge from what you were given, and any sign of copied work. In overall, sum up the "
        "project in two or three sentences. Use Markdown."
    )


def review_prompt(doc: dict, repo_text: str) -> str:
    a = doc["assignment"]
    ps = "\n".join(f"- id {p['id']}: {p['title']} ({p['points']:g} points). {p.get('guidance', '')}" for p in parts(doc))
    return (f"{{The project is}} {doc.get('title', '')}\n{_cut(a.get('preamble', ''), 20_000)}\n\n"
            f"{{The parts it is marked on}}\n{ps}\n\n{repo_text}\n\n"
            "{The student's write-up is the attached PDF.}")


def _parse_review(text: str, doc: dict) -> dict:
    d = json.loads(text)
    by_id = {str(p.get("id")): str(p.get("comments") or "") for p in d.get("parts") or []}
    return {"overall": str(d.get("overall") or ""), "staff_notes": str(d.get("staff_notes") or ""),
            "parts": {p["id"]: by_id.get(p["id"], "") for p in parts(doc)}}


async def review_submission(llm: LLM, gh: GitHub, store: Store, storage, course: dict, ch: str, aid: str,
                            doc: dict, sub: dict, by: str) -> dict:
    """Draft review comments per part and store them on the submission."""
    from v2.routes_blobs import blob_path
    student = sub["student"]
    p = sub.get("project") or {}
    try:
        repo_text, images = await repo_material(gh, p["repo"])
        msg = Message("user", [{"text": review_prompt(doc, repo_text)},
                               {"file_data": {"file_uri": storage.uri(blob_path(course, ch, p["writeup"]["sha256"])),
                                              "mime_type": "application/pdf"}},
                               *images])
        c = await llm.generate("scoring", review_system(course), [msg], preferred=course.get("ai_model") or None,
                               json_schema=REVIEW_SCHEMA)
        await usage.record(store, course=course, course_handle=ch, user=student, purpose="grading",
                           role="scoring", model=c.model, usage=c.usage)
        review = {**_parse_review(c.text, doc), "model": c.model}
    except Exception as e:  # noqa: BLE001
        logging.error("Project review failed %s/%s %s: %s", ch, aid, student, e)
        from agent_service import public_error_message
        msg = str(e) if isinstance(e, GitHubError) else public_error_message(e)
        review = {"error": msg, "model": None}
    review.update(reviewed_at=utcnow(), reviewed_by=by, attempt=sub.get("attempt", 1),
                  commit=(p.get("repo") or {}).get("commit"))
    await store.update_submission(ch, aid, student, {"review": review})
    await store.log_event({"type": "project_review", "org_id": usage.org_key(course), "course_handle": ch,
                           "assignment_id": aid, "student": student, "attempt": review["attempt"],
                           "error": review.get("error"), "by": by})
    return review


# ---------------------------------------------------------------------------
# Marks from staff
# ---------------------------------------------------------------------------

def grade_from_marks(doc: dict, sub: dict, marks: dict[str, dict], grader: str) -> dict:
    ps = {p["id"]: p for p in parts(doc)}
    unknown = sorted(set(marks) - set(ps))
    if unknown:
        raise HTTPException(422, f"No part {', '.join(unknown)} in this project.")
    missing = [pid for pid in ps if pid not in marks]
    if missing:
        raise HTTPException(422, f"Give marks for every part (missing: {', '.join(missing)}).")
    per = {}
    for pid, p in ps.items():
        m = float(marks[pid]["marks"])
        if m > float(p["points"]):
            raise HTTPException(422, f"Part {pid} is out of {p['points']:g}.")
        per[pid] = {"marks": m, "max": float(p["points"]), "feedback": marks[pid].get("feedback") or "", "model": None}
    raw = sum(r["marks"] for r in per.values())
    late = sub.get("late")
    return {"total": schedule.apply_penalty(raw, late), "max": sum(r["max"] for r in per.values()),
            "raw_total": raw, "late_penalty_percent": (late or {}).get("penalty_percent") or 0,
            "questions": per, "graded_at": utcnow(), "graded_by": grader,
            "attempt": sub.get("attempt", 1), "released": False, "errors": []}
