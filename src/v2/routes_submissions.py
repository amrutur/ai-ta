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
from v2 import grade_review, grading, schedule, usage, workspace
from v2.authz import CourseAccess, Principal, current_principal, get_store, require_course_role
from v2.llm import LLM, Retriever, get_llm, get_retriever
from v2.lti import ags
from v2.lti.services import PlatformServices, get_platform_services
from v2.schemas import GradeAccept, GradeRelease, GradeRun, QuestionMark, SubmissionCreate
from v2.store import Store, norm_email, utcnow

router = APIRouter(prefix="/courses/{course_handle}/assignments/{assignment_id}", tags=["v2 submissions"])

_STAFF = ("ta", "instructor")


def _cut(s: str, n: int) -> str:
    return s if len(s) <= n else s[:n] + "\n... [truncated]"


async def staff_emails(store: Store, ch: str) -> set[str]:
    """The course's TAs and instructors (any status)."""
    return {m["email"] for m in await store.list_members(ch) if m.get("role") in _STAFF}


def is_staff_test(sub: dict, staff: set[str]) -> bool:
    """A submission made by course staff, to try the assignment out. It can be
    graded, but it is never released, sent to the LMS or counted with the
    students'. Submissions from before the flag are recognised by role."""
    return bool(sub.get("staff_test")) or sub["student"] in staff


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
    shown = grade_review.published(grade)
    if staff and grade:
        out["grade"] = grade
    elif shown:
        out["grade"] = {**shown, "graded_at": grade["graded_at"], "released_at": grade.get("released_at")}
    if grade and not shown and not staff:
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
        "late": late, "staff_test": staff,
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
            "unmatched": [q.id for q in assignment.questions if q.id not in found], "late": late,
            "staff_test": staff}


@router.get("/submissions")
async def list_submissions(course_handle: str, assignment_id: str,
                           _: CourseAccess = Depends(require_course_role("ta")),
                           store: Store = Depends(get_store)):
    subs = await store.list_submissions(course_handle, assignment_id)
    staff = await staff_emails(store, course_handle)
    open_req: dict[str, int] = {}
    for r in await store.list_regrade_requests(course_handle, assignment_id, status="open"):
        open_req[r["student"]] = open_req.get(r["student"], 0) + 1
    out = []
    for s in sorted(subs, key=lambda s: s["student"]):
        row = {k: s.get(k) for k in ("student", "attempt", "submitted_at", "status", "late")}
        row["staff_test"] = is_staff_test(s, staff)
        if s.get("project"):
            repo = s["project"]["repo"]
            row["repo"] = f"{repo['owner']}/{repo['name']}"
            r = s.get("review") or {}
            row["review"] = ("error" if r.get("error") else "current" if r.get("attempt") == s.get("attempt")
                             else "old") if r else None
        if s.get("grade"):
            g = s["grade"]
            row.update(total=g["total"], max=g["max"], released=g["released"],
                       grade_review=grade_review.review_state(g), changed_since_release=grade_review.changed_since_release(g))
        row["open_regrades"] = open_req.get(s["student"], 0)
        out.append(row)
    return {"submissions": out}


@router.get("/submissions/me")
async def my_submission(course_handle: str, assignment_id: str,
                        access: CourseAccess = Depends(require_course_role("student")),
                        principal: Principal = Depends(current_principal),
                        store: Store = Depends(get_store)):
    sub = await store.get_submission(course_handle, assignment_id, principal.email)
    if sub is None:
        raise HTTPException(404, "You have not submitted this assignment.")
    out = _summary(sub, staff=False)
    if access.role in _STAFF:
        # Staff trying the assignment see their grade at once, as a student would after release.
        g = sub.get("grade")
        out.update(staff_test=True, status=sub.get("status"))
        if g:
            out["grade"] = {**grade_review.snapshot(g), "graded_at": g["graded_at"], "released_at": None}
        return {**out, "regrade_requests": [], "regrade_limit": 0}
    if out.get("grade"):
        course = await store.get_course_cached(course_handle) or {}
        reqs = await store.list_regrade_requests(course_handle, assignment_id, student=principal.email)
        out["regrade_requests"] = [regrade_view(r) for r in sorted(reqs, key=lambda r: r["requested_at"])]
        out["regrade_limit"] = grade_review.regrade_limit(course)
    return out


def regrade_view(r: dict, staff: bool = False) -> dict:
    keys = ["id", "question_id", "reason", "status", "requested_at", "note", "decided_at", "marks_before", "marks_after"]
    if staff:
        keys += ["student", "assignment_id", "attempt", "max", "decided_by"]
    return {k: r.get(k) for k in keys}


@router.get("/submissions/{student}")
async def get_submission(course_handle: str, assignment_id: str, student: str,
                         _: CourseAccess = Depends(require_course_role("ta")),
                         store: Store = Depends(get_store)):
    sub = await store.get_submission(course_handle, assignment_id, student)
    if sub is None:
        raise HTTPException(404, f"No submission from {student}.")
    reqs = await store.list_regrade_requests(course_handle, assignment_id, student=student)
    return {**_summary(sub, staff=True), "responses": sub.get("responses"), "review": sub.get("review"),
            "staff_test": is_staff_test(sub, await staff_emails(store, course_handle)),
            "published": (sub.get("grade") or {}).get("published"),
            "changed_since_release": grade_review.changed_since_release(sub.get("grade")),
            "audit": await store.list_grade_audit(course_handle, assignment_id, student),
            "regrade_requests": [regrade_view(r, staff=True) for r in sorted(reqs, key=lambda r: r["requested_at"])]}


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
    if body.questions:
        unknown = sorted(set(body.questions) - {q.id for q in assignment.questions})
        if unknown:
            raise HTTPException(422, f"No question {', '.join(unknown)} in this assignment.")
    regrade = body.regrade or bool(body.questions)
    course = await store.get_course(course_handle) or {}
    subs = {s["student"]: s for s in await store.list_submissions(course_handle, assignment_id)}
    wanted = [norm_email(e) for e in body.students] if body.students else sorted(subs)
    missing = [e for e in wanted if e not in subs]
    todo = [e for e in wanted if e in subs and (regrade or not subs[e].get("grade"))]
    skipped = [e for e in wanted if e in subs and e not in todo]

    async def one(email: str):
        return email, await grading.grade_submission(llm, retriever, store, course, course_handle,
                                                     assignment_id, assignment, subs[email], principal.email,
                                                     questions=body.questions, replace_overrides=body.replace_overrides)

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
    staff = await staff_emails(store, course_handle)
    for s in await store.list_submissions(course_handle, assignment_id):
        g = s.get("grade")
        if not g or is_staff_test(s, staff):
            continue
        if body.release and (not g.get("released") or grade_review.changed_since_release(g)
                             or not g.get("published")):
            g = grade_review.publish(g)
        elif not body.release and g.get("released"):
            g = grade_review.withdraw(g)
        else:
            continue
        await store.update_submission(course_handle, assignment_id, s["student"], {"grade": g})
        changed.append(s["student"])
    course = await store.get_course(course_handle) or {}
    await store.log_event({"type": "grade_release", "org_id": usage.org_key(course),
                           "course_handle": course_handle, "assignment_id": assignment_id,
                           "release": body.release, "students": changed, "by": principal.email})
    out: dict = {"released" if body.release else "withdrawn": changed}
    if changed:
        lms = await send_to_lms(store, services, course_handle, assignment_id, changed)
        if lms is not None:
            out["lms"] = lms
    return out


async def send_to_lms(store: Store, services: PlatformServices, ch: str, aid: str, students: list[str]) -> dict | None:
    """Post these students' grades to the LMS; a failure there never undoes a release."""
    try:
        return await ags.publish_grades(store, services, ch, aid, students)
    except Exception as e:  # noqa: BLE001
        logging.error("AGS publish failed for %s/%s: %s", ch, aid, e)
        return {"error": f"{type(e).__name__}: {e}"[:300]}


# ---------------------------------------------------------------------------
# Grade review (phase 8b, ARCHITECTURE §9.6)
# ---------------------------------------------------------------------------

async def _graded_submission(store: Store, ch: str, aid: str, student: str) -> tuple[dict, dict]:
    doc = await _assignment(store, ch, aid, staff=True)
    if not schedule.graded(doc):
        raise HTTPException(409, "Practice assignments are not graded.")
    sub = await store.get_submission(ch, aid, norm_email(student))
    if sub is None:
        raise HTTPException(404, f"No submission from {student}.")
    if not sub.get("grade"):
        raise HTTPException(409, "This submission has not been graded yet.")
    return doc, sub


def _staff_grade_view(sub: dict) -> dict:
    g = sub["grade"]
    return {"student": sub["student"], "grade": g, "grade_review": grade_review.review_state(g),
            "changed_since_release": grade_review.changed_since_release(g)}


@router.put("/submissions/{student}/grade/questions/{question_id}")
async def set_question_mark(course_handle: str, assignment_id: str, student: str, question_id: str,
                            body: QuestionMark,
                            _: CourseAccess = Depends(require_course_role("ta")),
                            principal: Principal = Depends(current_principal),
                            store: Store = Depends(get_store)):
    """Change one question's marks and feedback by hand. The AI's result is
    kept beside it, and a rerun of the grader leaves the change in place.
    A released grade shows the change to the student after the next release."""
    doc, sub = await _graded_submission(store, course_handle, assignment_id, student)
    grade, audit = grade_review.change(sub["grade"], question_id, body.marks, body.feedback, principal.email,
                                       "staff", body.reason, ai_graded=not schedule.is_project(doc))
    course = await store.get_course(course_handle) or {}
    await grade_review.save(store, course, course_handle, assignment_id, sub["student"], grade, [audit])
    return _staff_grade_view({**sub, "grade": grade})


@router.delete("/submissions/{student}/grade/questions/{question_id}")
async def undo_question_mark(course_handle: str, assignment_id: str, student: str, question_id: str,
                             _: CourseAccess = Depends(require_course_role("ta")),
                             principal: Principal = Depends(current_principal),
                             store: Store = Depends(get_store)):
    """Go back to the AI grader's marks and feedback for one question."""
    _, sub = await _graded_submission(store, course_handle, assignment_id, student)
    grade, audit = grade_review.clear_override(sub["grade"], question_id, principal.email)
    course = await store.get_course(course_handle) or {}
    await grade_review.save(store, course, course_handle, assignment_id, sub["student"], grade, [audit])
    return _staff_grade_view({**sub, "grade": grade})


@router.post("/grades/accept")
async def accept_grades(course_handle: str, assignment_id: str, body: GradeAccept,
                        _: CourseAccess = Depends(require_course_role("ta")),
                        principal: Principal = Depends(current_principal),
                        store: Store = Depends(get_store)):
    """Mark AI grades as reviewed. Grades with grading errors are left out:
    regrade those questions or set their marks by hand."""
    if not schedule.graded(await _assignment(store, course_handle, assignment_id, staff=True)):
        raise HTTPException(409, "Practice assignments are not graded.")
    wanted = {norm_email(e) for e in body.students} if body.students else None
    accepted, errors = [], []
    staff = await staff_emails(store, course_handle)
    for s in await store.list_submissions(course_handle, assignment_id):
        g = s.get("grade")
        if (not g or (wanted is not None and s["student"] not in wanted) or g.get("reviewed")
                or is_staff_test(s, staff)):
            continue
        if g.get("errors"):
            errors.append(s["student"])
            continue
        await store.update_submission(course_handle, assignment_id, s["student"],
                                      {"grade": {**g, "reviewed": {"by": principal.email, "at": utcnow()}}})
        accepted.append(s["student"])
    if accepted:
        course = await store.get_course(course_handle) or {}
        await store.log_event({"type": "grades_accepted", "org_id": usage.org_key(course),
                               "course_handle": course_handle, "assignment_id": assignment_id,
                               "students": sorted(accepted), "by": principal.email})
    return {"accepted": sorted(accepted), "with_errors": sorted(errors)}
