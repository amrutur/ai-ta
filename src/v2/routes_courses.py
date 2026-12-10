"""Course settings, enrollment and membership (ARCHITECTURE §5.2).

Enrollment modes (``courses/{ch}.enrollment_mode``):
  open      any signed-in user who enrols becomes an active student
            (default for courses created by v1, preserving v1 behaviour)
  approval  enrolment creates a *pending* membership; staff approve it
  lti       memberships come only from the LMS (LTI launches / NRPS sync)

Join links (``courses/{ch}.join = {code, enabled}``, looked up through
``join_codes/{code}``): once an instructor creates one, enrolling needs the
code, and turning the link off stops self-enrolment. Courses without a link
keep enrolling by handle, as before.

The course page content (``description`` in markdown, ``links`` and
``announcements``) is visible to every member.
"""

from __future__ import annotations

import secrets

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
from v2.grade_review import regrade_limit
from v2.schemas import AnnouncementCreate, CourseUpdate, EnrollBody, JoinLinkSet, MemberSet, RosterImport
from v2.store import Store, norm_email, utcnow

router = APIRouter(prefix="/courses/{course_handle}", tags=["v2 courses"])
join_router = APIRouter(tags=["v2 courses"])

_STAFF = ("ta", "instructor")
MAX_ANNOUNCEMENTS = 50

_PUBLIC_COURSE_FIELDS = ("course_handle", "course_name", "course_topics", "org_id", "term_id",
                         "course_id", "institution_id", "enrollment_mode", "isactive_tutor")


def _course_view(ch: str, course: dict, staff: bool = True) -> dict:
    out = {k: course.get(k) for k in _PUBLIC_COURSE_FIELDS}
    out["course_handle"] = ch
    out["enrollment_mode"] = enrollment_mode(course)
    out["description"] = course.get("description") or ""
    out["links"] = course.get("links") or []
    out["announcements"] = course.get("announcements") or []
    out["environment"] = course.get("environment")
    out["regrade_requests_per_question"] = regrade_limit(course)
    if staff:
        out["join"] = course.get("join")
        out["assessment_enabled"] = course.get("assessment_enabled", True)
    return out


@router.get("")
async def get_course(course_handle: str, access: CourseAccess = Depends(require_course_role("student")),
                     store: Store = Depends(get_store)):
    course = await store.get_course(course_handle)
    return {**_course_view(course_handle, course, access.role in _STAFF), "your_role": access.role}


@router.patch("")
async def update_course(course_handle: str, body: CourseUpdate,
                        _: CourseAccess = Depends(require_course_role("instructor")),
                        store: Store = Depends(get_store)):
    fields = body.model_dump(exclude_none=True)
    if "environment" in body.model_fields_set and body.environment is None:
        fields["environment"] = None        # an explicit null removes it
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
async def enroll(course_handle: str, body: EnrollBody | None = None,
                 principal: Principal = Depends(current_principal),
                 store: Store = Depends(get_store)):
    course = await store.get_course(course_handle)
    if course is None:
        raise HTTPException(404, f"Course '{course_handle}' not found.")
    return await _enroll(store, principal, course_handle, course, (body or EnrollBody()).code)


async def _enroll(store: Store, principal: Principal, course_handle: str, course: dict, code: str | None) -> dict:
    current = await resolve_course_access(store, principal.email, course_handle, course)
    if current.status == "removed":
        raise HTTPException(403, "You were removed from this course. Contact the instructor.")
    if current.role is not None:
        return {"role": current.role, "status": current.status}
    mode = enrollment_mode(course)
    if mode == "lti":
        raise HTTPException(403, "This course is managed by your LMS. Open it from your course page there.")
    join = course.get("join")
    if join and not join.get("enabled"):
        raise HTTPException(403, "Joining this course is turned off. Ask the instructor.")
    if join and not (code and secrets.compare_digest(code, join.get("code") or "")):
        raise HTTPException(403, "Use the course's join link from your instructor.")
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


# ---------------------------------------------------------------------------
# Join links
# ---------------------------------------------------------------------------

@router.post("/join-link")
async def set_join_link(course_handle: str, body: JoinLinkSet,
                        _: CourseAccess = Depends(require_course_role("instructor")),
                        store: Store = Depends(get_store)):
    """Create, re-issue, turn off or back on the course's join link."""
    course = await store.get_course(course_handle) or {}
    if enrollment_mode(course) == "lti" and body.enabled:
        raise HTTPException(409, "This course's members come from the LMS, so it has no join link.")
    join = dict(course.get("join") or {})
    if body.reissue or not join.get("code"):
        if join.get("code"):
            await store.delete_join_code(join["code"])
        join["code"] = secrets.token_urlsafe(9)
        await store.set_join_code(join["code"], course_handle)
    join["enabled"] = body.enabled
    join["updated_at"] = utcnow()
    await store.update_course(course_handle, {"join": join})
    return join


async def _by_code(store: Store, code: str) -> tuple[str, dict]:
    entry = await store.get_join_code(code)
    course = await store.get_course(entry["course_handle"]) if entry else None
    if course is None or (course.get("join") or {}).get("code") != code:
        raise HTTPException(404, "This join link is not valid. Ask your instructor for a new one.")
    return entry["course_handle"], course


@join_router.get("/join/{code}")
async def join_info(code: str, principal: Principal = Depends(current_principal),
                    store: Store = Depends(get_store)):
    """What a student sees before joining: the course, and where they stand."""
    ch, course = await _by_code(store, code)
    org = await store.get_org_cached(course.get("org_id") or "") or {}
    current = await resolve_course_access(store, principal.email, ch, course)
    return {"course_handle": ch, "course_name": course.get("course_name", ch),
            "term_id": course.get("term_id"), "institution": org.get("name") or course.get("org_id"),
            "instructor_name": course.get("instructor_name") or "",
            "enrollment_mode": enrollment_mode(course), "enabled": bool(course["join"].get("enabled")),
            "your_role": current.role, "your_status": current.status}


@join_router.post("/join/{code}")
async def join_course(code: str, principal: Principal = Depends(current_principal),
                      store: Store = Depends(get_store)):
    ch, course = await _by_code(store, code)
    return {"course_handle": ch, **await _enroll(store, principal, ch, course, code)}


# ---------------------------------------------------------------------------
# Announcements
# ---------------------------------------------------------------------------

@router.post("/announcements", status_code=201)
async def post_announcement(course_handle: str, body: AnnouncementCreate,
                            _: CourseAccess = Depends(require_course_role("instructor")),
                            principal: Principal = Depends(current_principal),
                            store: Store = Depends(get_store)):
    course = await store.get_course(course_handle) or {}
    item = {"id": secrets.token_hex(6), "text": body.text.strip(), "created_at": utcnow(),
            "by": principal.email, "by_name": principal.name or ""}
    items = [item, *(course.get("announcements") or [])][:MAX_ANNOUNCEMENTS]
    await store.update_course(course_handle, {"announcements": items})
    return item


@router.delete("/announcements/{announcement_id}")
async def delete_announcement(course_handle: str, announcement_id: str,
                              _: CourseAccess = Depends(require_course_role("instructor")),
                              store: Store = Depends(get_store)):
    course = await store.get_course(course_handle) or {}
    items = course.get("announcements") or []
    kept = [a for a in items if a.get("id") != announcement_id]
    if len(kept) == len(items):
        raise HTTPException(404, "Announcement not found.")
    await store.update_course(course_handle, {"announcements": kept})
    return {"deleted": announcement_id}
