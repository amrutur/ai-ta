"""Regrade requests (phase 8b, ARCHITECTURE §9.6).

    POST /v2/courses/{ch}/assignments/{aid}/regrade-requests   a student asks, per question, with a reason
    GET  /v2/courses/{ch}/regrade-requests                     the staff queue (?status=open|accepted|declined|all, ?assignment_id=)
    POST /v2/courses/{ch}/regrade-requests/{rid}               staff accept with new marks, or decline with a note

A student may ask only about a released grade, at most
``regrade_requests_per_question`` times per question (course setting,
default 1), and not while a request on that question is waiting. Accepting
changes the question's marks like any staff change (audited, AI result kept
beside it); the student sees the new marks after the next release, which
also updates the LMS. An instructor can accept and release at once.
"""

from __future__ import annotations

import hashlib
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query

from v2 import grade_review, schedule, usage
from v2.authz import CourseAccess, Principal, current_principal, get_store, require_course_role
from v2.lti.services import PlatformServices, get_platform_services
from v2.routes_submissions import _assignment, regrade_view, send_to_lms
from v2.schemas import RegradeDecision, RegradeRequestCreate
from v2.store import Store, norm_email, utcnow

router = APIRouter(prefix="/courses/{course_handle}", tags=["v2 regrades"])


def request_id(aid: str, student: str, qid: str, n: int) -> str:
    return hashlib.sha256(f"{aid}\n{norm_email(student)}\n{qid}\n{n}".encode()).hexdigest()[:24]


@router.post("/assignments/{assignment_id}/regrade-requests", status_code=201)
async def request_regrade(course_handle: str, assignment_id: str, body: RegradeRequestCreate,
                          access: CourseAccess = Depends(require_course_role("student")),
                          principal: Principal = Depends(current_principal),
                          store: Store = Depends(get_store)):
    if access.role != "student":
        raise HTTPException(403, "Only students ask for regrades; staff change marks on the submission page.")
    doc = await _assignment(store, course_handle, assignment_id, staff=False)
    if not schedule.graded(doc):
        raise HTTPException(409, "Practice assignments are not graded.")
    course = await store.get_course(course_handle) or {}
    limit = grade_review.regrade_limit(course)
    if limit <= 0:
        raise HTTPException(403, "Regrade requests are turned off for this course. Ask the instructor.")
    sub = await store.get_submission(course_handle, assignment_id, principal.email)
    shown = grade_review.published((sub or {}).get("grade"))
    if not shown:
        raise HTTPException(409, "You can ask for a regrade once your grade is released.")
    qid = body.question_id
    if qid not in shown["questions"]:
        raise HTTPException(422, f"No question {qid} in your grade.")
    mine = [r for r in await store.list_regrade_requests(course_handle, assignment_id, student=principal.email)
            if r.get("question_id") == qid]
    if any(r.get("status") == "open" for r in mine):
        raise HTTPException(409, f"Your regrade request on question {qid} is still waiting for an answer.")
    if len(mine) >= limit:
        raise HTTPException(409, f"You have already asked for a regrade of question {qid}"
                            + ("." if limit == 1 else f" {limit} times."))
    n = len(mine) + 1
    req = {
        "course_handle": course_handle, "assignment_id": assignment_id, "student": principal.email,
        "question_id": qid, "n": n, "reason": body.reason, "status": "open", "requested_at": utcnow(),
        "attempt": sub.get("attempt"), "marks_before": shown["questions"][qid]["marks"],
        "max": shown["questions"][qid]["max"],
    }
    rid = request_id(assignment_id, principal.email, qid, n)
    if not await store.create_regrade_request(course_handle, rid, req):
        raise HTTPException(409, f"Your regrade request on question {qid} is already recorded.")
    await store.log_event({"type": "regrade_request", "org_id": usage.org_key(course), "course_handle": course_handle,
                           "assignment_id": assignment_id, "student": principal.email, "question_id": qid,
                           "request_id": rid, "reason": body.reason})
    return regrade_view({**req, "id": rid})


@router.get("/regrade-requests")
async def regrade_queue(course_handle: str,
                        status: Literal["open", "accepted", "declined", "all"] = Query("open"),
                        assignment_id: str | None = None,
                        _: CourseAccess = Depends(require_course_role("ta")),
                        store: Store = Depends(get_store)):
    reqs = await store.list_regrade_requests(course_handle, assignment_id,
                                             status=None if status == "all" else status)
    reqs.sort(key=lambda r: r["requested_at"])
    return {"requests": [regrade_view(r, staff=True) for r in reqs]}


@router.post("/regrade-requests/{rid}")
async def decide_regrade(course_handle: str, rid: str, body: RegradeDecision,
                         access: CourseAccess = Depends(require_course_role("ta")),
                         principal: Principal = Depends(current_principal),
                         store: Store = Depends(get_store),
                         services: PlatformServices = Depends(get_platform_services)):
    req = await store.get_regrade_request(course_handle, rid)
    if req is None:
        raise HTTPException(404, "No such regrade request.")
    if req.get("status") != "open":
        raise HTTPException(409, f"This request was already {req.get('status')}.")
    if body.release and access.role != "instructor":
        raise HTTPException(403, "Only instructors release grades.")
    aid, student, qid = req["assignment_id"], req["student"], req["question_id"]
    course = await store.get_course(course_handle) or {}
    decided = {"status": "accepted" if body.decision == "accept" else "declined", "note": body.note.strip(),
               "decided_by": principal.email, "decided_at": utcnow()}
    out: dict = {}
    if body.decision == "accept":
        if body.marks is None:
            raise HTTPException(422, "Give the new marks to accept a regrade request.")
        doc = await _assignment(store, course_handle, aid, staff=True)
        sub = await store.get_submission(course_handle, aid, student)
        if not sub or not sub.get("grade"):
            raise HTTPException(409, "The submission has no grade any more.")
        grade, audit = grade_review.change(sub["grade"], qid, body.marks, body.feedback, principal.email,
                                           "regrade_request", body.note.strip() or req.get("reason", ""),
                                           ai_graded=not schedule.is_project(doc))
        audit["request_id"] = rid
        if body.release:
            grade = grade_review.publish(grade)
        await grade_review.save(store, course, course_handle, aid, student, grade, [audit])
        decided["marks_after"] = float(body.marks)
        if body.release:
            lms = await send_to_lms(store, services, course_handle, aid, [student])
            if lms is not None:
                out["lms"] = lms
        out["changed_since_release"] = grade_review.changed_since_release(grade)
    await store.update_regrade_request(course_handle, rid, decided)
    await store.log_event({"type": "regrade_decision", "org_id": usage.org_key(course), "course_handle": course_handle,
                           "assignment_id": aid, "student": student, "question_id": qid, "request_id": rid,
                           **decided, "released": body.release})
    return {"request": regrade_view({**req, **decided, "id": rid}, staff=True), **out}
