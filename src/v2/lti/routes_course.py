"""Instructor endpoints for a course's LMS link (ARCHITECTURE §7).

  ``GET  /v2/courses/{ch}/lti[?check=true]``              linked LMS courses; check calls each service
  ``POST /v2/courses/{ch}/lti/roster-sync``               NRPS → memberships
  ``POST /v2/courses/{ch}/assignments/{aid}/grades/lms-sync``  resend released grades (AGS)

Grade release itself (``…/grades/release``) publishes to the LMS as it goes.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from v2.authz import CourseAccess, get_store, is_platform_admin, require_course_role
from v2.lti import ags, nrps
from v2.lti.services import (
    SCOPE_LINEITEM,
    SCOPE_LINEITEM_RO,
    SCOPE_NRPS,
    PlatformServices,
    ServiceError,
    get_platform_services,
)
from v2.store import Store

router = APIRouter(prefix="/courses/{course_handle}", tags=["v2 lti"])


async def _check(services: PlatformServices, reg: dict, ctx: dict) -> dict:
    out = {}
    if ctx.get("nrps_url"):
        try:
            r = await services.request(reg, [SCOPE_NRPS], "GET", ctx["nrps_url"], accept=nrps.CONTAINER_CT)
            out["nrps"] = (f"ok: {len((r.json() or {}).get('members') or [])} members on the first page"
                           if r.status_code == 200 else f"HTTP {r.status_code}")
        except Exception as e:  # noqa: BLE001
            out["nrps"] = f"{type(e).__name__}: {e}"[:300]
    scopes = ctx.get("ags_scopes") or []
    read = SCOPE_LINEITEM if SCOPE_LINEITEM in scopes else SCOPE_LINEITEM_RO if SCOPE_LINEITEM_RO in scopes else None
    if ctx.get("ags_lineitems_url") and read:
        try:
            r = await services.request(reg, [read], "GET", ctx["ags_lineitems_url"], accept=ags.CONTAINER_CT)
            out["ags"] = (f"ok: {len(r.json() or [])} grade columns" if r.status_code == 200
                          else f"HTTP {r.status_code}")
        except Exception as e:  # noqa: BLE001
            out["ags"] = f"{type(e).__name__}: {e}"[:300]
    return out


@router.get("/lti")
async def lti_status(course_handle: str, check: bool = False,
                     _: CourseAccess = Depends(require_course_role("instructor")),
                     store: Store = Depends(get_store),
                     services: PlatformServices = Depends(get_platform_services)):
    course = await store.get_course(course_handle) or {}
    rows = []
    for ctx in await store.list_lti_contexts(course_handle):
        reg = await store.get_lti_registration(ctx.get("reg_id", "")) or {}
        row = {"context_key": ctx["key"], "issuer": ctx.get("issuer"), "lms": reg.get("name") or ctx.get("issuer"),
               "context_title": ctx.get("context_title"), "context_label": ctx.get("context_label"),
               "roster_service": bool(ctx.get("nrps_url")), "grade_service": bool(ctx.get("ags_lineitems_url")),
               "grade_scopes": ctx.get("ags_scopes") or [], "registration_active": reg.get("status") == "active"}
        if check and reg:
            row["check"] = await _check(services, reg, ctx)
        rows.append(row)
    return {"lti_managed": bool(course.get("lti_managed")), "contexts": rows}


@router.post("/lti/roster-sync")
async def roster_sync(course_handle: str, _: CourseAccess = Depends(require_course_role("instructor")),
                      store: Store = Depends(get_store),
                      services: PlatformServices = Depends(get_platform_services)):
    try:
        return await nrps.sync_roster(store, services, course_handle, lambda e: is_platform_admin(store, e))
    except ServiceError as e:
        raise HTTPException(409, str(e)) from None


@router.post("/assignments/{assignment_id}/grades/lms-sync")
async def grades_lms_sync(course_handle: str, assignment_id: str, all: bool = False,
                          _: CourseAccess = Depends(require_course_role("instructor")),
                          store: Store = Depends(get_store),
                          services: PlatformServices = Depends(get_platform_services)):
    """Resend released grades the LMS has not acknowledged (``all=true``: every graded submission)."""
    if await store.get_assignment(course_handle, assignment_id) is None:
        raise HTTPException(404, f"Assignment '{assignment_id}' not found.")
    subs = await store.list_submissions(course_handle, assignment_id)
    if all:
        todo = [s["student"] for s in subs if s.get("grade")]
    else:
        todo = [s["student"] for s in subs if (s.get("grade") or {}).get("released")
                and (s.get("lms_sync") or {}).get("status") != "sent"]
    result = await ags.publish_grades(store, services, course_handle, assignment_id, todo)
    if result is None:
        raise HTTPException(409, "This course is not linked to an LMS course.")
    return result
