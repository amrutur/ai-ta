"""Platform-operator and organisation endpoints (ARCHITECTURE §2, §5.2).

Onboarding flow:
  1. A prospective org admin calls ``POST /v2/orgs`` and gets a *pending* org
     (they become its org_admin).
  2. A platform admin activates it: ``PATCH /v2/platform/orgs/{org_id}``.
  3. Instructors ask to join: ``POST /v2/orgs/{org_id}/join`` (pending).
  4. The org admin approves them: ``PUT /v2/orgs/{org_id}/members/{email}``.
  5. Approved instructors create courses: ``POST /v2/orgs/{org_id}/courses``.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

import config
from database import make_course_handle
from v2 import bridge
from v2.authz import (
    OrgAccess,
    Principal,
    current_principal,
    get_store,
    require_org_role,
    require_platform_admin,
)
from v2.schemas import CourseCreate, OrgCreate, OrgMemberSet, OrgUpdate, PlatformAdminGrant
from v2.store import Store, norm_email, utcnow

router = APIRouter(tags=["v2 platform & orgs"])


# ---------------------------------------------------------------------------
# Platform operator
# ---------------------------------------------------------------------------

@router.get("/platform/orgs")
async def list_orgs(_: Principal = Depends(require_platform_admin), store: Store = Depends(get_store)):
    return {"orgs": sorted(await store.list_orgs(), key=lambda o: o.get("org_id", ""))}


@router.patch("/platform/orgs/{org_id}")
async def update_org(org_id: str, body: OrgUpdate, _: Principal = Depends(require_platform_admin),
                     store: Store = Depends(get_store)):
    if await store.get_org(org_id) is None:
        raise HTTPException(404, f"Organisation '{org_id}' not found.")
    fields = body.model_dump(exclude_none=True)
    if not fields:
        raise HTTPException(400, "Nothing to update.")
    fields["updated_at"] = utcnow()
    await store.update_org(org_id, fields)
    return await store.get_org(org_id)


@router.post("/platform/admins")
async def set_platform_admin(body: PlatformAdminGrant, principal: Principal = Depends(require_platform_admin),
                             store: Store = Depends(get_store)):
    email = norm_email(body.email)
    if email == principal.email and not body.grant:
        raise HTTPException(400, "You cannot revoke your own platform admin role.")
    user = await store.get_user(email) or {}
    roles = set(user.get("platform_roles") or [])
    roles = roles | {"platform_admin"} if body.grant else roles - {"platform_admin"}
    await store.set_platform_roles(email, sorted(roles))
    return {"email": email, "platform_roles": sorted(roles)}


# ---------------------------------------------------------------------------
# Organisations
# ---------------------------------------------------------------------------

@router.post("/orgs", status_code=201)
async def create_org(body: OrgCreate, principal: Principal = Depends(current_principal),
                     store: Store = Depends(get_store)):
    if await store.get_org(body.org_id) is not None:
        raise HTTPException(409, f"Organisation '{body.org_id}' already exists.")
    status = "active" if principal.platform_admin else "pending"
    org = await store.create_org(body.org_id, body.name, principal.email, status=status)
    await store.set_org_member(body.org_id, principal.email, "org_admin", "active")
    return org


@router.get("/orgs/{org_id}")
async def get_org(access: OrgAccess = Depends(require_org_role("instructor", "org_admin"))):
    return {**access.org, "your_role": access.role}


@router.post("/orgs/{org_id}/join")
async def join_org(org_id: str, principal: Principal = Depends(current_principal),
                   store: Store = Depends(get_store)):
    if await store.get_org(org_id) is None:
        raise HTTPException(404, f"Organisation '{org_id}' not found.")
    existing = await store.get_org_member(org_id, principal.email)
    if existing is not None:
        return existing
    await store.set_org_member(org_id, principal.email, "instructor", "pending")
    return await store.get_org_member(org_id, principal.email)


@router.get("/orgs/{org_id}/members")
async def list_org_members(org_id: str, _: OrgAccess = Depends(require_org_role("org_admin")),
                           store: Store = Depends(get_store)):
    coll = store.db.collection("orgs").document(org_id).collection("members")
    return {"members": [s.to_dict() async for s in coll.stream()]}


@router.put("/orgs/{org_id}/members/{email}")
async def set_org_member(org_id: str, email: str, body: OrgMemberSet,
                         access: OrgAccess = Depends(require_org_role("org_admin")),
                         principal: Principal = Depends(current_principal),
                         store: Store = Depends(get_store)):
    if norm_email(email) == principal.email and not access.via_admin:
        raise HTTPException(400, "You cannot change your own organisation role.")
    await store.set_org_member(org_id, email, body.role, body.status)
    return await store.get_org_member(org_id, email)


@router.post("/orgs/{org_id}/courses", status_code=201)
async def create_course(org_id: str, body: CourseCreate,
                        access: OrgAccess = Depends(require_org_role("instructor", "org_admin")),
                        principal: Principal = Depends(current_principal),
                        store: Store = Depends(get_store)):
    return await new_course(store, org_id, body, principal.email, principal.name, "manual")


async def new_course(store: Store, org_id: str, body: CourseCreate, email: str, name: str, source: str) -> dict:
    """Create a course with *email* as its instructor (also used by LTI setup). 409 if it exists."""
    ch = make_course_handle(body.institution_id or org_id, body.term_id, body.course_id)
    if not ch or await store.get_course(ch) is not None:
        raise HTTPException(409, f"Course '{ch}' already exists.")
    now = utcnow()
    course = {
        "course_handle": ch, "org_id": org_id,
        "institution_id": body.institution_id or org_id, "term_id": body.term_id, "course_id": body.course_id,
        "course_name": body.course_name, "course_topics": body.course_topics,
        "enrollment_mode": body.enrollment_mode, "lti_managed": body.enrollment_mode == "lti",
        # v1-compatible fields (read by v1 endpoints and authz legacy checks)
        "instructor_gmail": email, "instructor_email": email,
        "instructor_name": name, "created_by": email, "created_at": now,
        "folder_name": f"{getattr(config, 'bucket_name', '')}/{ch}/",
        "isactive_tutor": True, "student_rate_limit": None, "student_rate_limit_window": None,
    }
    await store.create_course(ch, course)
    await store.set_member(ch, email, "instructor", "active", source, name=name)
    bridge.cache_course(ch, course)
    return course
