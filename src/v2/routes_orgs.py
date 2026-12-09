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
from v2 import bridge, org_policy
from v2.authz import (
    OrgAccess,
    Principal,
    current_principal,
    get_store,
    require_org_role,
    require_platform_admin,
)
from v2.media import effective_limits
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
async def get_org(access: OrgAccess = Depends(require_org_role("instructor", "org_admin")),
                  store: Store = Depends(get_store)):
    platform_doc = await store.get_platform_config_cached()
    return {**access.org, "your_role": access.role,
            "policies": org_policy.policies_of(access.org).model_dump(),
            # The ceiling for the org's own media limits, and what its courses get now.
            "platform_media_limits": effective_limits(platform_doc, None).model_dump(),
            "media_limits": effective_limits(platform_doc, None, access.org).model_dump()}


@router.post("/orgs/{org_id}/join")
async def join_org(org_id: str, principal: Principal = Depends(current_principal),
                   store: Store = Depends(get_store)):
    if await store.get_org(org_id) is None:
        raise HTTPException(404, f"Organisation '{org_id}' not found.")
    existing = await store.get_org_member(org_id, principal.email)
    # Someone declined or removed earlier may ask again; the admin decides again.
    if existing is not None and existing.get("status") != "removed":
        return existing
    await store.set_org_member(org_id, principal.email, "instructor", "pending")
    return await store.get_org_member(org_id, principal.email)


@router.get("/orgs/{org_id}/public")
async def org_public(org_id: str, _: Principal = Depends(current_principal), store: Store = Depends(get_store)):
    """Name and status only, for the instructor join page (any signed-in person)."""
    org = await store.get_org(org_id)
    if org is None:
        raise HTTPException(404, f"Organisation '{org_id}' not found.")
    return {"org_id": org_id, "name": org.get("name", org_id), "status": org.get("status")}


@router.put("/orgs/{org_id}/policies")
async def set_policies(org_id: str, body: org_policy.OrgPolicies,
                       access: OrgAccess = Depends(require_org_role("org_admin")),
                       principal: Principal = Depends(current_principal),
                       store: Store = Depends(get_store)):
    """Replace the org's policies. Media limits may only lower the platform's."""
    platform_doc = await store.get_platform_config_cached()
    try:
        problems = org_policy.media_problems(platform_doc, body.media_limits)
    except ValueError as e:
        raise HTTPException(422, f"Invalid media limits: {e}") from None
    if problems:
        raise HTTPException(422, "Media limits may only be lower than the platform's: " + "; ".join(problems))
    policies = body.model_dump()
    await store.update_org(org_id, {"policies": policies, "updated_at": utcnow(), "updated_by": principal.email})
    return policies


@router.get("/orgs/{org_id}/courses")
async def org_courses(org_id: str, _: OrgAccess = Depends(require_org_role("org_admin")),
                      store: Store = Depends(get_store)):
    keys = ("course_handle", "course_name", "course_id", "term_id", "enrollment_mode", "isactive_tutor",
            "instructor_name", "instructor_email", "created_at")
    courses = [{k: c.get(k) for k in keys} for c in await store.list_org_courses(org_id)]
    return {"courses": sorted(courses, key=lambda c: (str(c.get("term_id") or ""), c["course_handle"]), reverse=True)}


@router.get("/orgs/{org_id}/members")
async def list_org_members(org_id: str, _: OrgAccess = Depends(require_org_role("org_admin")),
                           store: Store = Depends(get_store)):
    return {"members": await store.list_org_members(org_id)}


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
    defaults = org_policy.policies_of(await store.get_org(org_id)).course_defaults
    mode = body.enrollment_mode if "enrollment_mode" in body.model_fields_set else defaults.enrollment_mode
    course = {
        "course_handle": ch, "org_id": org_id,
        "institution_id": body.institution_id or org_id, "term_id": body.term_id, "course_id": body.course_id,
        "course_name": body.course_name, "course_topics": body.course_topics,
        "enrollment_mode": mode, "lti_managed": mode == "lti",
        # v1-compatible fields (read by v1 endpoints and authz legacy checks)
        "instructor_gmail": email, "instructor_email": email,
        "instructor_name": name, "created_by": email, "created_at": now,
        "folder_name": f"{getattr(config, 'bucket_name', '')}/{ch}/",
        "isactive_tutor": defaults.isactive_tutor, "student_rate_limit": None, "student_rate_limit_window": None,
    }
    await store.create_course(ch, course)
    await store.set_member(ch, email, "instructor", "active", source, name=name)
    bridge.cache_course(ch, course)
    return course
