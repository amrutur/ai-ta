"""Assignment and Grade Services: line items and scores (ARCHITECTURE §7).

Each AI-TA assignment has one LMS line item per linked LMS context, kept in
``assignments/{aid}.lti_lineitems[context_key]``. The URL comes from either:

* a launch of a deep-linked activity, whose AGS claim names its own
  ``lineitem`` (the platform created it from our ``lineItem`` content item); or
* on first publish, a lookup by ``resourceId = assignment id`` in the
  context's line-items container, creating one when there is none (needs the
  ``lineitem`` scope).

Released grades are posted as AGS scores (``FullyGraded``); a withdrawn
release posts a score without ``scoreGiven``, which clears it. The student
is identified by the ``lti_sub`` recorded on their course membership; members
the LMS has never seen are reported as skipped. Every submission records the
outcome in ``lms_sync``.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
from urllib.parse import urlencode, urlsplit, urlunsplit

from platform_config import get as cfg
from v2 import schedule
from v2.lti.services import SCOPE_LINEITEM, SCOPE_LINEITEM_RO, SCOPE_SCORE, PlatformServices, ServiceError
from v2.store import Store, utcnow

LINEITEM_CT = "application/vnd.ims.lis.v2.lineitem+json"
CONTAINER_CT = "application/vnd.ims.lis.v2.lineitemcontainer+json"
SCORE_CT = "application/vnd.ims.lis.v1.score+json"
TAG = "aita"


def scores_url(lineitem: str) -> str:
    u = urlsplit(lineitem)
    return urlunsplit((u.scheme, u.netloc, u.path.rstrip("/") + "/scores", u.query, ""))


def _with_query(url: str, params: dict) -> str:
    u = urlsplit(url)
    q = (u.query + "&" if u.query else "") + urlencode(params)
    return urlunsplit((u.scheme, u.netloc, u.path, q, ""))


def max_points(doc: dict) -> float:
    a = doc.get("assignment") or {}
    pts = a.get("total_points")
    if pts is None:
        pts = sum(float(q.get("points") or 0) for q in a.get("questions") or [])
    return float(pts or 0)


async def record_lineitem(store: Store, ch: str, aid: str, ctx_key: str, url: str) -> None:
    doc = await store.get_assignment(ch, aid)
    if doc is None or not url:
        return
    items = dict(doc.get("lti_lineitems") or {})
    if items.get(ctx_key) != url:
        items[ctx_key] = url
        await store.update_assignment(ch, aid, {"lti_lineitems": items})


async def ensure_lineitem(store: Store, services: PlatformServices, reg: dict, ctx: dict,
                          ch: str, aid: str, doc: dict) -> str:
    known = (doc.get("lti_lineitems") or {}).get(ctx["key"])
    if known:
        return known
    container = ctx.get("ags_lineitems_url")
    scopes = ctx.get("ags_scopes") or []
    if not container:
        raise ServiceError("The LMS course offers no grade service (AGS). Enable grade sync for the tool.")
    if SCOPE_LINEITEM not in scopes and SCOPE_LINEITEM_RO not in scopes:
        raise ServiceError("The LMS did not grant access to grade columns; add the activity through "
                           "'Select content' (deep linking) and launch it once.")
    read_scope = SCOPE_LINEITEM if SCOPE_LINEITEM in scopes else SCOPE_LINEITEM_RO
    r = await services.request(reg, [read_scope], "GET", _with_query(container, {"resource_id": aid}),
                               accept=CONTAINER_CT)
    if r.status_code != 200:
        raise ServiceError(f"Listing the LMS grade columns failed: {r.status_code}")
    items = r.json() if isinstance(r.json(), list) else []
    match = [i for i in items if str(i.get("resourceId")) == aid]
    match.sort(key=lambda i: i.get("tag") != TAG)
    if match:
        url = match[0]["id"]
    else:
        if SCOPE_LINEITEM not in scopes:
            raise ServiceError("The LMS has no grade column for this assignment and did not allow AI-TA "
                               "to create one.")
        body = {"scoreMaximum": max_points(doc) or 1, "label": doc.get("title") or aid,
                "resourceId": aid, "tag": TAG, **lineitem_dates(doc)}
        r = await services.request(reg, [SCOPE_LINEITEM], "POST", container, accept=LINEITEM_CT,
                                   json_body=body, content_type=LINEITEM_CT)
        if r.status_code not in (200, 201):
            raise ServiceError(f"Creating the LMS grade column failed: {r.status_code} {r.text[:200]}")
        url = r.json()["id"]
    await record_lineitem(store, ch, aid, ctx["key"], url)
    doc.setdefault("lti_lineitems", {})[ctx["key"]] = url
    return url


def _iso(t) -> str:
    return t.astimezone(dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def lineitem_dates(doc: dict) -> dict:
    """``startDateTime`` / ``endDateTime`` for a line item: the open and due dates."""
    out = {}
    if (o := schedule.open_at(doc)) is not None:
        out["startDateTime"] = _iso(o)
    if (d := schedule.aware(doc.get("due_at"))) is not None:
        out["endDateTime"] = _iso(d)
    return out


async def sync_lineitem_dates(store: Store, services: PlatformServices, ch: str, aid: str) -> dict:
    """Put the assignment's dates on its known LMS line items (GET, then PUT the
    whole line item, as AGS asks). Cleared dates are removed."""
    doc = await store.get_assignment(ch, aid) or {}
    items = doc.get("lti_lineitems") or {}
    contexts = {c["key"]: c for c in await store.list_lti_contexts(ch)}
    dates = lineitem_dates(doc)
    out: dict = {}
    for key, url in sorted(items.items()):
        ctx = contexts.get(key)
        reg = await store.get_lti_registration(ctx.get("reg_id", "")) if ctx else None
        if ctx is None or reg is None or reg.get("status", "active") != "active":
            out[key] = "LMS registration missing or disabled"
            continue
        if SCOPE_LINEITEM not in (ctx.get("ags_scopes") or []):
            out[key] = "the LMS did not allow AI-TA to change grade columns"
            continue
        try:
            r = await services.request(reg, [SCOPE_LINEITEM], "GET", url, accept=LINEITEM_CT)
            if r.status_code != 200:
                out[key] = f"reading the grade column failed: {r.status_code}"
                continue
            item = {k: v for k, v in r.json().items() if k not in ("startDateTime", "endDateTime")}
            r = await services.request(reg, [SCOPE_LINEITEM], "PUT", url, accept=LINEITEM_CT,
                                       json_body={**item, **dates}, content_type=LINEITEM_CT)
            out[key] = "ok" if r.status_code in (200, 201, 204) else f"updating the grade column failed: {r.status_code}"
        except Exception as e:  # noqa: BLE001  (network)
            out[key] = f"{type(e).__name__}: {e}"[:300]
    return {"dates": out}


def score_payload(user_id: str, grade: dict | None) -> dict:
    now = utcnow().isoformat(timespec="milliseconds").replace("+00:00", "Z")
    from v2.grade_review import published
    shown = published(grade)   # the released copy: later staff changes wait for the next release
    if shown:
        return {"userId": user_id, "scoreGiven": float(shown["total"]), "scoreMaximum": float(shown["max"]),
                "activityProgress": "Completed", "gradingProgress": "FullyGraded", "timestamp": now}
    return {"userId": user_id, "activityProgress": "Submitted", "gradingProgress": "PendingManual",
            "timestamp": now}


# A platform rejects a score whose timestamp is not newer than the last one it
# holds (AGS: "MUST NOT" process it; Moodle answers 409). Moodle compares whole
# seconds, so a withdrawal sent within a second of the release is refused.
CONFLICT_WAIT_S = 1.1
_sleep = asyncio.sleep  # tests replace this


async def _post_score(services: PlatformServices, reg: dict, lineitem: str, payload: dict, fresh):
    """POST one score; on 409, wait past the platform's timestamp resolution and
    send once more with a new timestamp (``fresh()`` rebuilds the payload)."""
    r = await services.request(reg, [SCOPE_SCORE], "POST", scores_url(lineitem), json_body=payload,
                               content_type=SCORE_CT)
    if r.status_code == 409:
        await _sleep(CONFLICT_WAIT_S)
        r = await services.request(reg, [SCOPE_SCORE], "POST", scores_url(lineitem), json_body=fresh(),
                                   content_type=SCORE_CT)
    return r


async def publish_grades(store: Store, services: PlatformServices, ch: str, aid: str,
                         students: list[str] | None = None) -> dict | None:
    """Post the current grade state of *students* (default: every submission)
    to the LMS. None when the course has no LMS context."""
    contexts = [c for c in await store.list_lti_contexts(ch)]
    if not contexts:
        return None
    doc = await store.get_assignment(ch, aid) or {}
    regs: dict[str, dict | None] = {}
    lineitems: dict[str, str] = {}
    errors: dict[str, str] = {}
    for ctx in contexts:
        rid = ctx.get("reg_id", "")
        if rid not in regs:
            regs[rid] = await store.get_lti_registration(rid)
        reg = regs[rid]
        if reg is None or reg.get("status", "active") != "active":
            errors[ctx["key"]] = "LMS registration missing or disabled"
            continue
        try:
            lineitems[ctx["key"]] = await ensure_lineitem(store, services, reg, ctx, ch, aid, doc)
        except ServiceError as e:
            errors[ctx["key"]] = str(e)
        except Exception as e:  # noqa: BLE001  (network)
            errors[ctx["key"]] = f"{type(e).__name__}: {e}"[:300]

    subs = await store.list_submissions(ch, aid)
    if students is not None:
        wanted = set(students)
        subs = [s for s in subs if s["student"] in wanted]
    out: dict = {"sent": [], "failed": [], "skipped": [],
                 "contexts": {k: ("ok" if k in lineitems else errors.get(k)) for k in (c["key"] for c in contexts)}}
    sem = asyncio.Semaphore(cfg().lti.score_concurrency)

    async def one(sub: dict):
        email = sub["student"]
        member = await store.get_member(ch, email) or {}
        if sub.get("staff_test") or member.get("role") in ("ta", "instructor"):
            out["skipped"].append({"student": email, "reason": "staff test submission"})
            return
        sub_id, iss = member.get("lti_sub"), member.get("lti_issuer")
        targets = [c for c in contexts if c["key"] in lineitems and c.get("issuer") == iss]
        if not sub_id or not targets:
            reason = "no LMS account" if not sub_id else "no grade column in that LMS course"
            out["skipped"].append({"student": email, "reason": reason})
            return
        payload = score_payload(sub_id, sub.get("grade"))
        error = ""
        async with sem:
            for ctx in targets:
                try:
                    r = await _post_score(services, regs[ctx["reg_id"]], lineitems[ctx["key"]], payload,
                                          lambda: score_payload(sub_id, sub.get("grade")))
                except Exception as e:  # noqa: BLE001
                    error = f"{type(e).__name__}: {e}"[:300]
                    continue
                if r.status_code in (200, 201, 202, 204):
                    error = ""
                    break
                error = f"{r.status_code} {r.text[:200]}"
        sync = {"status": "failed" if error else "sent", "at": utcnow(), "error": error or None,
                "score": payload.get("scoreGiven")}
        await store.update_submission(ch, aid, email, {"lms_sync": sync})
        if error:
            out["failed"].append({"student": email, "error": error})
        else:
            out["sent"].append(email)

    await asyncio.gather(*(one(s) for s in subs))
    for k in ("sent",):
        out[k].sort()
    if out["failed"] or errors:
        logging.warning("AGS publish %s/%s: %d failed, context errors %s", ch, aid, len(out["failed"]), errors)
    return out
