"""Notebook submissions, grading and grade release (ARCHITECTURE §9.3).

A student submits their notebook; the server extracts their answer to every
question with ``aita_format`` and stores them. Course staff grade
submissions (streamed progress, like v1 ``/grade_notebook``); students see a
grade only once the instructor releases it. When the course is linked to an
LMS course, release (and withdrawal) is posted to the LMS gradebook via AGS
(``v2.lti.ags``).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging

from aita_format import Assignment, canonical_json, extract_responses, trim_notebook
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse

from platform_config import get as cfg
from v2 import grading, schedule, usage, workspace
from v2.authz import CourseAccess, Principal, current_principal, get_store, require_course_role
from v2.llm import LLM, Retriever, get_llm, get_retriever
from v2.lti import ags
from v2.lti.services import PlatformServices, get_platform_services
from v2.schemas import GradeRelease, GradeRun, SubmissionCreate
from v2.store import Store, norm_email, utcnow

router = APIRouter(prefix="/courses/{course_handle}/assignments/{assignment_id}", tags=["v2 submissions"])

_STAFF = ("ta", "instructor")


def _cut(s: str, n: int) -> str:
    return s if len(s) <= n else s[:n] + "\n... [truncated]"


async def _assignment(store: Store, ch: str, aid: str, staff: bool) -> dict:
    doc = await store.get_assignment(ch, aid)
    if doc is None or (not staff and doc.get("status") not in ("published", "closed")):
        raise HTTPException(404, f"Assignment '{aid}' not found.")
    return doc


def _summary(sub: dict, staff: bool) -> dict:
    out = {k: sub.get(k) for k in ("student", "attempt", "submitted_at", "status", "answered", "blank", "late")}
    if sub.get("project"):
        out["project"] = sub["project"]
    grade = sub.get("grade")
    if grade and (staff or grade.get("released")):
        out["grade"] = grade if staff else {
            "total": grade["total"], "max": grade["max"], "graded_at": grade["graded_at"],
            "raw_total": grade.get("raw_total", grade["total"]),
            "late_penalty_percent": grade.get("late_penalty_percent") or 0,
            "questions": {qid: {k: r.get(k) for k in ("marks", "max", "feedback")}
                          for qid, r in grade["questions"].items()},
        }
    elif grade:
        out["status"] = "submitted"  # an unreleased grade is invisible to the student
    return out


@router.post("/submissions", status_code=201)
async def submit(course_handle: str, assignment_id: str, body: SubmissionCreate,
                 access: CourseAccess = Depends(require_course_role("student")),
                 principal: Principal = Depends(current_principal),
                 store: Store = Depends(get_store)):
    staff = access.role in _STAFF
    doc = await _assignment(store, course_handle, assignment_id, staff)
    if doc.get("status") == "closed" and not staff:
        raise HTTPException(403, "Submissions for this assignment are closed.")
    if schedule.is_project(doc):
        raise HTTPException(409, "A project is submitted with a write-up and a repository (project-submissions).")
    schedule.check_open(doc, staff)
    late = None if staff else schedule.lateness(doc, principal.email)
    assignment = Assignment.from_dict(doc["assignment"])
    lim = cfg().storage
    found: dict[str, dict] = {}
    if body.from_workspace:
        ws = await store.get_workspace(course_handle, assignment_id, principal.email)
        if ws is None:
            raise HTTPException(404, "You have no saved work for this assignment yet.")
        found = await workspace.answers(store, course_handle, assignment_id, principal.email, ws)
        source_sha = f"ws:{ws['rev']}"
    else:
        try:
            nb = trim_notebook(body.notebook, max_text_chars=lim.submission_output_chars, max_image_bytes=0)
            found = {qid: {"text": r.text, "outputs_text": r.outputs.text, "outputs_error": r.outputs.error,
                           "results": r.outputs.results, "blobs": [b["sha256"] for b in r.outputs.blobs]}
                     for qid, r in extract_responses(nb, assignment).items()}
        except Exception as e:  # noqa: BLE001
            raise HTTPException(422, f"Could not read the notebook: {type(e).__name__}") from None
        source_sha = hashlib.sha256(json.dumps(body.notebook, sort_keys=True, default=str).encode()).hexdigest()

    responses = {
        qid: {"text": _cut(r["text"], lim.submission_answer_chars),
              "outputs_text": _cut(r["outputs_text"], lim.submission_output_chars),
              "outputs_error": _cut(r["outputs_error"], lim.submission_output_chars // 4),
              "results_json": canonical_json(r.get("results")),
              "blobs": list(r.get("blobs") or [])}
        for qid, r in found.items()
    }
    answered = [q.id for q in assignment.questions
                if q.id in found and (found[q.id]["text"].strip() or found[q.id]["outputs_text"].strip()
                                      or found[q.id].get("results"))]
    blank = [q.id for q in assignment.questions if q.id not in answered]
    prev = await store.get_submission(course_handle, assignment_id, principal.email) or {}
    sub = {
        "student": principal.email, "attempt": int(prev.get("attempt") or 0) + 1,
        "submitted_at": utcnow(), "client": body.client, "status": "submitted",
        "assignment_version": doc.get("version", 1),
        "notebook_sha256": source_sha, "from_workspace": body.from_workspace,
        "responses": responses, "answered": answered, "blank": blank, "grade": None,
        "late": late,
    }
    if len(json.dumps(sub, default=str).encode()) > lim.max_submission_bytes:
        raise HTTPException(413, "The submission is too large. Clear large cell outputs and retry.")
    await store.put_submission(course_handle, assignment_id, principal.email, sub)
    course = await store.get_course(course_handle) or {}
    await store.log_event({
        "type": "submission", "org_id": usage.org_key(course), "course_handle": course_handle,
        "assignment_id": assignment_id, "student": principal.email, "attempt": sub["attempt"],
        "client": body.client, "answered": answered, "blank": blank,
        "notebook_sha256": sub["notebook_sha256"],
    })
    return {"attempt": sub["attempt"], "answered": answered, "blank": blank,
            "unmatched": [q.id for q in assignment.questions if q.id not in found], "late": late}


@router.get("/submissions")
async def list_submissions(course_handle: str, assignment_id: str,
                           _: CourseAccess = Depends(require_course_role("ta")),
                           store: Store = Depends(get_store)):
    subs = await store.list_submissions(course_handle, assignment_id)
    out = []
    for s in sorted(subs, key=lambda s: s["student"]):
        row = {k: s.get(k) for k in ("student", "attempt", "submitted_at", "status", "late")}
        if s.get("project"):
            repo = s["project"]["repo"]
            row["repo"] = f"{repo['owner']}/{repo['name']}"
            r = s.get("review") or {}
            row["review"] = ("error" if r.get("error") else "current" if r.get("attempt") == s.get("attempt")
                             else "old") if r else None
        if s.get("grade"):
            row.update(total=s["grade"]["total"], max=s["grade"]["max"], released=s["grade"]["released"])
        out.append(row)
    return {"submissions": out}


@router.get("/submissions/me")
async def my_submission(course_handle: str, assignment_id: str,
                        _: CourseAccess = Depends(require_course_role("student")),
                        principal: Principal = Depends(current_principal),
                        store: Store = Depends(get_store)):
    sub = await store.get_submission(course_handle, assignment_id, principal.email)
    if sub is None:
        raise HTTPException(404, "You have not submitted this assignment.")
    return _summary(sub, staff=False)


@router.get("/submissions/{student}")
async def get_submission(course_handle: str, assignment_id: str, student: str,
                         _: CourseAccess = Depends(require_course_role("ta")),
                         store: Store = Depends(get_store)):
    sub = await store.get_submission(course_handle, assignment_id, student)
    if sub is None:
        raise HTTPException(404, f"No submission from {student}.")
    return {**_summary(sub, staff=True), "responses": sub.get("responses"), "review": sub.get("review")}


@router.post("/grade")
async def grade(course_handle: str, assignment_id: str, body: GradeRun,
                _: CourseAccess = Depends(require_course_role("ta")),
                principal: Principal = Depends(current_principal),
                store: Store = Depends(get_store),
                llm: LLM = Depends(get_llm),
                retriever: Retriever = Depends(get_retriever)):
    """Grade submissions; streams NDJSON progress like v1 /grade_notebook.

    Each student is graded in an independent task started before the stream,
    so a dropped connection does not abort grading.
    """
    doc = await _assignment(store, course_handle, assignment_id, staff=True)
    if not schedule.graded(doc):
        raise HTTPException(409, "Practice assignments are not graded.")
    if schedule.is_project(doc):
        raise HTTPException(409, "Projects are marked by staff, part by part. Draft AI reviews with /reviews.")
    assignment = Assignment.from_dict(doc["assignment"])
    course = await store.get_course(course_handle) or {}
    subs = {s["student"]: s for s in await store.list_submissions(course_handle, assignment_id)}
    wanted = [norm_email(e) for e in body.students] if body.students else sorted(subs)
    missing = [e for e in wanted if e not in subs]
    todo = [e for e in wanted if e in subs and (body.regrade or not subs[e].get("grade"))]
    skipped = [e for e in wanted if e in subs and e not in todo]

    async def one(email: str):
        return email, await grading.grade_submission(llm, retriever, store, course, course_handle,
                                                     assignment_id, assignment, subs[email], principal.email)

    tasks = [asyncio.ensure_future(one(e)) for e in todo]

    async def gen():
        yield json.dumps({"type": "progress", "message": f"Grading {len(todo)} submission(s); "
                          f"{len(skipped)} already graded, {len(missing)} not submitted."}) + "\n"
        results = []
        pending = set(tasks)
        while pending:
            done, pending = await asyncio.wait(pending, timeout=cfg().grading.heartbeat_s, return_when=asyncio.FIRST_COMPLETED)
            if not done:
                yield json.dumps({"type": "heartbeat"}) + "\n"
                continue
            for t in done:
                try:
                    email, g = t.result()
                except Exception as e:  # noqa: BLE001
                    logging.error("Grading task failed: %s", e)
                    yield json.dumps({"type": "progress", "message": "A submission could not be graded."}) + "\n"
                    continue
                results.append({"student": email, "total": g["total"], "max": g["max"], "errors": g["errors"]})
                yield json.dumps({"type": "progress", "message": f"Graded {email}: {g['total']:g}/{g['max']:g}"
                                  + (f" (errors on {', '.join(g['errors'])})" if g["errors"] else "")}) + "\n"
        yield json.dumps({"type": "done", "graded": sorted(results, key=lambda r: r["student"]),
                          "skipped": skipped, "missing": missing}) + "\n"

    return StreamingResponse(gen(), media_type="application/x-ndjson")


@router.post("/grades/release")
async def release_grades(course_handle: str, assignment_id: str, body: GradeRelease,
                         _: CourseAccess = Depends(require_course_role("instructor")),
                         principal: Principal = Depends(current_principal),
                         store: Store = Depends(get_store),
                         services: PlatformServices = Depends(get_platform_services)):
    if not schedule.graded(await _assignment(store, course_handle, assignment_id, staff=True)):
        raise HTTPException(409, "Practice assignments are not graded.")
    changed = []
    for s in await store.list_submissions(course_handle, assignment_id):
        g = s.get("grade")
        if g and g.get("released") != body.release:
            g = {**g, "released": body.release, "released_at": utcnow() if body.release else None}
            await store.update_submission(course_handle, assignment_id, s["student"], {"grade": g})
            changed.append(s["student"])
    course = await store.get_course(course_handle) or {}
    await store.log_event({"type": "grade_release", "org_id": usage.org_key(course),
                           "course_handle": course_handle, "assignment_id": assignment_id,
                           "release": body.release, "students": changed, "by": principal.email})
    out: dict = {"released" if body.release else "withdrawn": changed}
    if changed:
        try:   # the LMS gradebook follows; a failure there never undoes the release
            lms = await ags.publish_grades(store, services, course_handle, assignment_id, changed)
        except Exception as e:  # noqa: BLE001
            logging.error("AGS publish failed for %s/%s: %s", course_handle, assignment_id, e)
            lms = {"error": f"{type(e).__name__}: {e}"[:300]}
        if lms is not None:
            out["lms"] = lms
    return out
