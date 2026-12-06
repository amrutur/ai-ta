"""Course settings, enrollment and membership (ARCHITECTURE §5.2).

Enrollment modes (``courses/{ch}.enrollment_mode``):
  open      any signed-in user who enrols becomes an active student
            (default for courses created by v1, preserving v1 behaviour)
  approval  enrolment creates a *pending* membership; staff approve it
  lti       memberships come only from the LMS (LTI launches / NRPS sync)
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

import config
from pdf_utils import parse_roster_csv
from v2 import bridge
from v2.authz import (
    CourseAccess,
    Principal,
    current_principal,
    enrollment_mode,
    get_store,
    require_course_role,
    resolve_course_access,
)
from v2.schemas import CourseUpdate, MemberSet, RosterImport
from v2.store import Store, norm_email, utcnow

router = APIRouter(prefix="/courses/{course_handle}", tags=["v2 courses"])

_PUBLIC_COURSE_FIELDS = ("course_handle", "course_name", "course_topics", "org_id", "term_id",
                         "course_id", "institution_id", "enrollment_mode", "isactive_tutor")


def _course_view(ch: str, course: dict) -> dict:
    out = {k: course.get(k) for k in _PUBLIC_COURSE_FIELDS}
    out["course_handle"] = ch
    out["enrollment_mode"] = enrollment_mode(course)
    return out


@router.get("")
async def get_course(course_handle: str, access: CourseAccess = Depends(require_course_role("student")),
                     store: Store = Depends(get_store)):
    course = await store.get_course(course_handle)
    return {**_course_view(course_handle, course), "your_role": access.role}


@router.patch("")
async def update_course(course_handle: str, body: CourseUpdate,
                        _: CourseAccess = Depends(require_course_role("instructor")),
                        store: Store = Depends(get_store)):
    fields = body.model_dump(exclude_none=True)
    if not fields:
        raise HTTPException(400, "Nothing to update.")
    if "enrollment_mode" in fields:
        fields["lti_managed"] = fields["enrollment_mode"] == "lti"
    fields["last_updated"] = utcnow()
    await store.update_course(course_handle, fields)
    bridge.cache_course(course_handle, fields)
    if {"course_name", "course_topics"} & set(fields):
            config.invalidate_course_runners(course_handle)  # names feed the agent prompts
    return _course_view(course_handle, await store.get_course(course_handle))


# ---------------------------------------------------------------------------
# Enrollment (student-initiated)
# ---------------------------------------------------------------------------

@router.post("/enroll")
async def enroll(course_handle: str, principal: Principal = Depends(current_principal),
                 store: Store = Depends(get_store)):
    course = await store.get_course(course_handle)
    if course is None:
        raise HTTPException(404, f"Course '{course_handle}' not found.")
    current = await resolve_course_access(store, principal.email, course_handle, course)
    if current.status == "removed":
        raise HTTPException(403, "You were removed from this course. Contact the instructor.")
    if current.role is not None:
        return {"role": current.role, "status": current.status}
    mode = enrollment_mode(course)
    if mode == "lti":
        raise HTTPException(403, "This course is managed by your LMS. Open it from your course page there.")
    status = "active" if mode == "open" else "pending"
    await store.set_member(course_handle, principal.email, "student", status, "self", name=principal.name)
    return {"role": "student", "status": status}


# ---------------------------------------------------------------------------
# Membership management (staff)
# ---------------------------------------------------------------------------

@router.get("/members")
async def list_members(course_handle: str, status: str | None = None,
                       _: CourseAccess = Depends(require_course_role("ta")),
                       store: Store = Depends(get_store)):
    return {"members": sorted(await store.list_members(course_handle, status), key=lambda m: m["email"])}


@router.put("/members/{email}")
async def set_member(course_handle: str, email: str, body: MemberSet,
                     access: CourseAccess = Depends(require_course_role("instructor")),
                     principal: Principal = Depends(current_principal),
                     store: Store = Depends(get_store)):
    if norm_email(email) == principal.email and not access.via_admin:
        raise HTTPException(400, "You cannot change your own role in this course.")
    existing = await store.get_member(course_handle, email)
    source = (existing or {}).get("source") or "manual"
    # A staff decision clears an LMS removal mark, so the LMS cannot undo it.
    extra = {"removed_by": None} if (existing or {}).get("removed_by") else None
    return await store.set_member(course_handle, email, body.role, body.status, source,
                                  name=body.name or (existing or {}).get("name", ""), extra=extra)


@router.delete("/members/{email}")
async def remove_member(course_handle: str, email: str,
                        access: CourseAccess = Depends(require_course_role("instructor")),
                        principal: Principal = Depends(current_principal),
                        store: Store = Depends(get_store)):
    if norm_email(email) == principal.email and not access.via_admin:
        raise HTTPException(400, "You cannot remove yourself from this course.")
    current = await resolve_course_access(store, email, course_handle)
    role = current.role or "student"
    # Writing an explicit "removed" doc also overrides implicit v1 memberships.
    return await store.set_member(course_handle, email, role, "removed", current.source or "manual")


@router.post("/members/import")
async def import_roster(course_handle: str, body: RosterImport,
                        _: CourseAccess = Depends(require_course_role("instructor")),
                        store: Store = Depends(get_store)):
    rows, skipped = parse_roster_csv(body.csv)
    added, unchanged, invalid = [], [], []
    for row in rows:
        email = norm_email(row.get("email"))
        if not email or "@" not in email:
            invalid.append({"row": row, "reason": "missing or invalid email"})
            continue
        existing = await store.get_member(course_handle, email)
        if existing and existing.get("status") == "active" and existing.get("role") == body.role:
            unchanged.append(email)
            continue
        if existing and existing.get("status") == "removed":
            invalid.append({"row": row, "reason": "previously removed; re-add individually"})
            continue
        extra = {"roll_no": row["roll_no"]} if row.get("roll_no") else None
        await store.set_member(course_handle, email, body.role, "active", "roster",
                               name=row.get("name", ""), extra=extra)
        added.append(email)
    return {"added": added, "unchanged": unchanged,
            "skipped": [{"line": n, "row": r, "reason": why} for n, r, why in skipped] + invalid}
