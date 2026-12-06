"""Usage reports (ARCHITECTURE §10). Dashboards arrive in phase 8."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException

from v2 import usage
from v2.authz import OrgAccess, Principal, get_store, require_org_role, require_platform_admin
from v2.store import Store

router = APIRouter(tags=["v2 usage"])
_MONTH = re.compile(r"^\d{6}$")


def _month(month: str | None) -> str:
    month = month or usage.month_key()
    if not _MONTH.match(month):
        raise HTTPException(422, "month must be YYYYMM")
    return month


@router.get("/orgs/{org_id}/usage")
async def org_usage(org_id: str, month: str | None = None, oa: OrgAccess = Depends(require_org_role("org_admin")),
                    store: Store = Depends(get_store)):
    month = _month(month)
    q = await usage.quota_status(store, {"org_id": org_id})
    doc = await store.get_usage_month(org_id, month) or {}
    if month != usage.month_key():
        q = usage.QuotaStatus(q.limit, int(doc.get("total_tokens") or 0))
    return {"org_id": org_id, "month": month, "quota_tokens": q.limit, "used_tokens": q.used,
            "fraction": round(q.fraction, 4) if q.limit else None,
            **{k: doc.get(k, 0) for k in ("input_tokens", "output_tokens", "cached_tokens", "calls")},
            "by_course": doc.get("by_course", {}), "by_purpose": doc.get("by_purpose", {})}


@router.get("/platform/usage")
async def platform_usage(month: str | None = None, _: Principal = Depends(require_platform_admin),
                         store: Store = Depends(get_store)):
    month = _month(month)
    rows = await store.list_usage_month(month)
    keys = ("org_id", "total_tokens", "input_tokens", "output_tokens", "calls")
    return {"month": month, "orgs": sorted(({k: r.get(k, 0) for k in keys} for r in rows),
                                           key=lambda r: -(r["total_tokens"] or 0))}
