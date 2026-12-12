"""Project assignments (ARCHITECTURE §9.5): save the brief and parts, submit a
write-up and a repository, draft AI reviews, enter marks per part.

    PUT  .../assignments/{aid}/project                       create or replace (instructor)
    POST .../assignments/{aid}/project-submissions           submit (multipart: writeup PDF, repo_url, ref, outputs_dir)
    GET  .../assignments/{aid}/submissions/{student}/writeup the PDF ("me" for your own)
    POST .../assignments/{aid}/reviews                       draft AI reviews (staff; NDJSON progress)
    PUT  .../assignments/{aid}/submissions/{student}/marks   marks and feedback per part (staff)
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import RedirectResponse, Response, StreamingResponse

from platform_config import get as cfg
from v2 import grade_review, project, schedule, usage
from v2.authz import CourseAccess, Principal, current_principal, get_store, require_course_role
from v2.blobstore import BlobStorage, get_blob_storage
from v2.llm import LLM, get_llm
from v2.project import GitHub, get_github
from v2.routes_assignments import _SETTINGS, _summary
from v2.routes_blobs import USABLE, blob_path, limits_for
from v2.routes_submissions import _assignment
from v2.schemas import _AID, GradeRun, ProjectMarks, ProjectSave
from v2.store import Store, norm_email, utcnow

router = APIRouter(prefix="/courses/{course_handle}/assignments/{assignment_id}", tags=["v2 projects"])

_STAFF = ("ta", "instructor")


def _project(doc: dict) -> dict:
    if not schedule.is_project(doc):
        raise HTTPException(409, "This assignment is not a project.")
    return doc


@router.put("/project")
async def save_project(course_handle: str, assignment_id: str, body: ProjectSave,
                       _: CourseAccess = Depends(require_course_role("instructor")),
                       principal: Principal = Depends(current_principal),
                       store: Store = Depends(get_store)):
    """Create a project, or replace its brief and parts (kind, dates,
    extensions, submissions and LMS grade column are kept)."""
    if not _AID.match(assignment_id):
        raise HTTPException(422, "assignment_id: letters, digits, '_', '-', '.'; max 100 chars")
    existing = await store.get_assignment(course_handle, assignment_id)
    if existing is not None and not schedule.is_project(existing):
        raise HTTPException(409, f"'{assignment_id}' is a notebook assignment. Choose another id for the project.")
    parts = [p.model_dump() for p in body.parts]
    now = utcnow()
    doc = {
        "assignment_id": assignment_id, "title": body.title,
        "assignment": project.assignment_dict(body.title, body.brief, parts),
        "project": {"parts": parts},
        "status": "published" if body.publish else (existing or {}).get("status", "draft"),
        "allow_agents": (existing or {}).get("allow_agents", False),
        "version": (existing or {}).get("version", 0) + 1,
        "created_at": (existing or {}).get("created_at", now),
        "created_by": (existing or {}).get("created_by", principal.email),
        "updated_at": now, "updated_by": principal.email,
    }
    for k in ("lti_lineitems", *_SETTINGS):
        if (existing or {}).get(k) is not None:
            doc[k] = existing[k]
    doc["kind"] = "project"
    await store.put_assignment(course_handle, assignment_id, doc)
    return {**_summary(doc), "parts": parts}


# ---------------------------------------------------------------------------
# Submitting
# ---------------------------------------------------------------------------

async def _read_pdf(f: UploadFile) -> bytes:
    limit = int(project.MAX_WRITEUP_MB * 1024 * 1024)
    data = await f.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"The write-up is over {project.MAX_WRITEUP_MB} MB. Compress its images and retry.")
    if not data.startswith(b"%PDF-"):
        raise HTTPException(415, "The write-up must be a PDF.")
    return data


async def _store_pdf(store: Store, storage: BlobStorage, course: dict, ch: str, data: bytes, name: str,
                     email: str) -> dict:
    sha = hashlib.sha256(data).hexdigest()
    meta = await store.get_blob(ch, sha)
    if meta is None or meta.get("status") not in USABLE:
        limits = await limits_for(store, course)
        if len(data) > int(limits.course_storage_gb * 1024 ** 3) - int(course.get("storage_bytes") or 0):
            raise HTTPException(413, "The course's storage is full; ask the instructor.")
        await storage.put(blob_path(course, ch, sha), data, "application/pdf")
        await store.put_blob(ch, sha, {
            "sha256": sha, "kind": "document", "content_type": "application/pdf", "name": name[:255],
            "size": len(data), "status": "uploaded", "uploaders": [email], "public": False, "info": {},
            "created_at": utcnow(), "created_by": email, "uploaded_at": utcnow()})
        await store.add_course_storage(ch, len(data))
    elif email not in (meta.get("uploaders") or []):
        await store.update_blob(ch, sha, {"uploaders": [*(meta.get("uploaders") or []), email]})
    return {"sha256": sha, "name": name[:255], "size": len(data)}


@router.post("/project-submissions", status_code=201)
async def submit_project(course_handle: str, assignment_id: str,
                         repo_url: str = Form(...), outputs_dir: str = Form(...), ref: str = Form(""),
                         client: str = Form("console"),
                         writeup: UploadFile | None = File(None),
                         access: CourseAccess = Depends(require_course_role("student")),
                         principal: Principal = Depends(current_principal),
                         store: Store = Depends(get_store),
                         storage: BlobStorage = Depends(get_blob_storage),
                         gh: GitHub = Depends(get_github)):
    """Submit the write-up (PDF) and the repository. The repository's commit
    is pinned now; sending no PDF keeps the previous attempt's write-up."""
    staff = access.role in _STAFF
    doc = _project(await _assignment(store, course_handle, assignment_id, staff))
    if doc.get("status") == "closed" and not staff:
        raise HTTPException(403, "Submissions for this assignment are closed.")
    schedule.check_open(doc, staff)
    late = None if staff else schedule.lateness(doc, principal.email)
    prev = await store.get_submission(course_handle, assignment_id, principal.email) or {}
    data = await _read_pdf(writeup) if writeup is not None and writeup.filename else None
    if data is None and not (prev.get("project") or {}).get("writeup"):
        raise HTTPException(422, "Attach your write-up (a PDF).")
    repo = await project.pin_repo(gh, repo_url, ref, outputs_dir)
    course = await store.get_course(course_handle) or {}
    w = (await _store_pdf(store, storage, course, course_handle, data, writeup.filename, principal.email)
         if data is not None else prev["project"]["writeup"])
    sub = {
        "student": principal.email, "attempt": int(prev.get("attempt") or 0) + 1,
        "submitted_at": utcnow(), "client": client[:20], "status": "submitted",
        "assignment_version": doc.get("version", 1),
        "project": {"repo": repo, "writeup": w},
        "staff_test": staff,
        "responses": {}, "answered": [], "blank": [], "grade": None, "late": late,
        "review": prev.get("review"),       # kept, marked as for an older attempt
    }
    await store.put_submission(course_handle, assignment_id, principal.email, sub)
    await store.log_event({
        "type": "submission", "org_id": usage.org_key(course), "course_handle": course_handle,
        "assignment_id": assignment_id, "student": principal.email, "attempt": sub["attempt"],
        "client": sub["client"], "repo": repo["url"], "commit": repo["commit"], "writeup_sha256": w["sha256"],
    })
    return {"attempt": sub["attempt"], "project": sub["project"], "late": late}


@router.get("/submissions/{student}/writeup")
async def get_writeup(course_handle: str, assignment_id: str, student: str,
                      access: CourseAccess = Depends(require_course_role("student")),
                      principal: Principal = Depends(current_principal),
                      store: Store = Depends(get_store),
                      storage: BlobStorage = Depends(get_blob_storage)):
    email = principal.email if student == "me" else norm_email(student)
    if access.role not in _STAFF and email != principal.email:
        raise HTTPException(404, "No such write-up.")
    sub = await store.get_submission(course_handle, assignment_id, email)
    w = ((sub or {}).get("project") or {}).get("writeup")
    if not w:
        raise HTTPException(404, "No such write-up.")
    course = await store.get_course_cached(course_handle) or {}
    path = blob_path(course, course_handle, w["sha256"])
    url = await storage.download_url(path, cfg().blobs.download_url_ttl_s, filename=w.get("name") or "writeup.pdf")
    if url.startswith("https://"):
        return RedirectResponse(url, 307)
    data = await storage.read(path)          # local and test storage have no signed URLs
    if data is None:
        raise HTTPException(404, "No such write-up.")
    return Response(data, media_type="application/pdf")


# ---------------------------------------------------------------------------
# Reviewing and marking
# ---------------------------------------------------------------------------

@router.post("/reviews")
async def draft_reviews(course_handle: str, assignment_id: str, body: GradeRun,
                        _: CourseAccess = Depends(require_course_role("ta")),
                        principal: Principal = Depends(current_principal),
                        store: Store = Depends(get_store),
                        storage: BlobStorage = Depends(get_blob_storage),
                        llm: LLM = Depends(get_llm),
                        gh: GitHub = Depends(get_github)):
    """Draft AI review comments per part (no marks); streams NDJSON progress.

    A submission whose review is for its current attempt is skipped unless
    ``regrade`` is set."""
    doc = _project(await _assignment(store, course_handle, assignment_id, staff=True))
    course = await store.get_course(course_handle) or {}
    subs = {s["student"]: s for s in await store.list_submissions(course_handle, assignment_id)}
    wanted = [norm_email(e) for e in body.students] if body.students else sorted(subs)
    missing = [e for e in wanted if e not in subs]

    def current(s: dict) -> bool:
        r = s.get("review") or {}
        return bool(r) and not r.get("error") and r.get("attempt") == s.get("attempt")

    todo = [e for e in wanted if e in subs and (body.regrade or not current(subs[e]))]
    skipped = [e for e in wanted if e in subs and e not in todo]
    sem = asyncio.Semaphore(4)

    async def one(email: str):
        async with sem:
            return email, await project.review_submission(llm, gh, store, storage, course, course_handle,
                                                          assignment_id, doc, subs[email], principal.email)

    tasks = [asyncio.ensure_future(one(e)) for e in todo]

    async def gen():
        yield json.dumps({"type": "progress", "message": f"Reviewing {len(todo)} submission(s); "
                          f"{len(skipped)} already reviewed, {len(missing)} not submitted."}) + "\n"
        results = []
        pending = set(tasks)
        while pending:
            done, pending = await asyncio.wait(pending, timeout=cfg().grading.heartbeat_s,
                                               return_when=asyncio.FIRST_COMPLETED)
            if not done:
                yield json.dumps({"type": "heartbeat"}) + "\n"
                continue
            for t in done:
                try:
                    email, r = t.result()
                except Exception as e:  # noqa: BLE001
                    logging.error("Review task failed: %s", e)
                    yield json.dumps({"type": "progress", "message": "A submission could not be reviewed."}) + "\n"
                    continue
                results.append({"student": email, "error": r.get("error")})
                yield json.dumps({"type": "progress", "message": f"Reviewed {email}"
                                  + (f": {r['error']}" if r.get("error") else "")}) + "\n"
        yield json.dumps({"type": "done", "reviewed": sorted(results, key=lambda r: r["student"]),
                          "skipped": skipped, "missing": missing}) + "\n"

    return StreamingResponse(gen(), media_type="application/x-ndjson")


@router.put("/submissions/{student}/marks")
async def set_marks(course_handle: str, assignment_id: str, student: str, body: ProjectMarks,
                    _: CourseAccess = Depends(require_course_role("ta")),
                    principal: Principal = Depends(current_principal),
                    store: Store = Depends(get_store)):
    """Marks and feedback for every part. Students keep seeing the released
    marks until the instructor releases grades again (which also updates the
    LMS). Changes to marked parts are audited."""
    doc = _project(await _assignment(store, course_handle, assignment_id, staff=True))
    email = norm_email(student)
    sub = await store.get_submission(course_handle, assignment_id, email)
    if sub is None:
        raise HTTPException(404, f"No submission from {email}.")
    grade = project.grade_from_marks(doc, sub, {k: v.model_dump() for k, v in body.parts.items()}, principal.email)
    old = sub.get("grade") if (sub.get("grade") or {}).get("attempt") == sub.get("attempt", 1) else None
    audits = [grade_review.audit_entry(pid, (old or {}).get("questions", {}).get(pid) or {}, r, principal.email, "staff")
              for pid, r in grade["questions"].items()
              if old and {k: (old["questions"].get(pid) or {}).get(k) for k in ("marks", "feedback")}
              != {k: r.get(k) for k in ("marks", "feedback")}]
    grade["changed_at"] = grade["graded_at"]
    grade["reviewed"] = {"by": principal.email, "at": grade["graded_at"]}
    grade = grade_review.keep_release(grade, sub.get("grade"))
    course = await store.get_course(course_handle) or {}
    await grade_review.save(store, course, course_handle, assignment_id, email, grade, audits)
    await store.log_event({
        "type": "grade", "org_id": usage.org_key(course), "course_handle": course_handle,
        "assignment_id": assignment_id, "student": email, "attempt": grade["attempt"], "total": grade["total"],
        "max": grade["max"], "questions": {pid: {"marks": r["marks"], "max": r["max"]} for pid, r in grade["questions"].items()},
        "errors": [], "graded_by": principal.email,
    })
    return {"student": email, "grade": grade}
