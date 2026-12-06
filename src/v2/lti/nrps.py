"""Names and Role Provisioning Services: roster sync (ARCHITECTURE §7).

Reads every linked context's membership container (following ``Link:
rel="next"`` pages), maps each LMS user to an AI-TA identity with the same
rules as a launch, and applies their role with the same rules
(:func:`v2.lti.launch.apply_role`). When every context was read completely
and the course is ``lti_managed``, LMS-sourced members who are no longer
active in the LMS are marked ``removed``; members added in AI-TA are never
touched.
"""

from __future__ import annotations

from platform_config import get as cfg
from v2.lti.launch import apply_role, course_role, map_identity
from v2.lti.services import SCOPE_NRPS, PlatformServices, ServiceError, next_link
from v2.store import Store

CONTAINER_CT = "application/vnd.ims.lti-nrps.v2.membershipcontainer+json"


async def fetch_members(services: PlatformServices, reg: dict, url: str) -> list[dict]:
    members, pages, seen = [], 0, set()
    while url:
        if url in seen or pages >= cfg().lti.nrps_max_pages:
            raise ServiceError("The LMS roster has too many pages (or a paging loop).")
        seen.add(url)
        r = await services.request(reg, [SCOPE_NRPS], "GET", url, accept=CONTAINER_CT)
        if r.status_code != 200:
            raise ServiceError(f"Reading the LMS roster failed: {r.status_code} {r.text[:200]}")
        members += list((r.json() or {}).get("members") or [])
        pages += 1
        url = next_link(r)
    return members


async def sync_roster(store: Store, services: PlatformServices, ch: str, is_admin) -> dict:
    course = await store.get_course(ch)
    if course is None:
        raise ServiceError(f"Course '{ch}' not found.")
    contexts = [c for c in await store.list_lti_contexts(ch) if c.get("nrps_url")]
    if not contexts:
        raise ServiceError("No linked LMS course offers a roster service (NRPS). Launch the tool from the "
                           "LMS course once, with 'share roster' enabled.")
    out = {"added": [], "updated": [], "unchanged": [], "removed": [], "ignored": 0, "errors": {}}
    active: set[str] = set()
    issuers: set[str] = set()
    for ctx in contexts:
        reg = await store.get_lti_registration(ctx.get("reg_id", ""))
        if reg is None or reg.get("status", "active") != "active":
            out["errors"][ctx["key"]] = "LMS registration missing or disabled"
            continue
        try:
            members = await fetch_members(services, reg, ctx["nrps_url"])
        except ServiceError as e:
            out["errors"][ctx["key"]] = str(e)
            continue
        except Exception as e:  # noqa: BLE001  (network)
            out["errors"][ctx["key"]] = f"{type(e).__name__}: {e}"[:300]
            continue
        iss = ctx["issuer"]
        issuers.add(iss)
        for m in members:
            sub = str(m.get("user_id") or "")
            role = course_role(m.get("roles") or [])
            if not sub or role is None or (m.get("status") or "Active") != "Active":
                out["ignored"] += 1
                continue
            name = m.get("name") or " ".join(x for x in (m.get("given_name"), m.get("family_name")) if x)
            email = await map_identity(store, reg, iss, sub, m.get("email") or "", name, is_admin)
            before = await store.get_member(ch, email)
            after = await apply_role(store, ch, course, email, name, role, iss, sub)
            active.add(email)
            if before is None:
                out["added"].append(email)
            elif (before.get("role"), before.get("status")) != (after.role, after.status):
                out["updated"].append(email)
            else:
                out["unchanged"].append(email)
    if not out["errors"] and course.get("lti_managed"):
        for m in await store.list_members(ch, "active"):
            if m.get("source") == "lti" and m.get("lti_issuer") in issuers and m["email"] not in active:
                await store.set_member(ch, m["email"], m["role"], "removed", "lti", extra={"removed_by": "lms"})
                out["removed"].append(m["email"])
    for k in ("added", "updated", "unchanged", "removed"):
        out[k] = sorted(set(out[k]))
    return out
