"""``/v2/me``: who am I, and which courses can I use (with which role)."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from v2.authz import Principal, current_principal, get_store, resolve_course_access
from v2.store import Store

router = APIRouter(tags=["v2 identity"])


@router.get("/me")
async def me(principal: Principal = Depends(current_principal), store: Store = Depends(get_store)):
    index = await store.list_user_course_index(principal.email)
    courses = await store.list_courses()
    out = []
    for ch, course in courses.items():
        if ch in index:
            role, status, source = index[ch].get("role"), index[ch].get("status"), "member"
        else:
            # v1 course without a v2 membership doc: implicit role from legacy fields.
            acc = await resolve_course_access(store, principal.email, ch, course)
            role, status, source = acc.role, acc.status, acc.source
        if role is None or status == "removed":
            continue
        out.append({
            "course_handle": ch,
            "course_name": course.get("course_name", ""),
            "role": role,
            "status": status,
            "source": source,
            "enrollment_mode": course.get("enrollment_mode") or "open",
        })
    out.sort(key=lambda c: c["course_handle"])
    return {"email": principal.email, "name": principal.name,
            "platform_admin": principal.platform_admin, "courses": out,
            "orgs": await _my_orgs(store, principal.email)}


async def _my_orgs(store: Store, email: str) -> list[dict]:
    """The orgs this person belongs to (from the per-user index), with each org's own status."""
    index = await store.list_user_org_index(email)
    orgs = []
    for org_id, entry in sorted(index.items()):
        org = await store.get_org_cached(org_id)
        if org is None or entry.get("status") == "removed":
            continue
        orgs.append({"org_id": org_id, "name": org.get("name", org_id), "role": entry.get("role"),
                     "status": entry.get("status"), "org_status": org.get("status")})
    return orgs
