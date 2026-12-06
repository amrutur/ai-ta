"""Usage ledger and per-org monthly token quota (ARCHITECTURE §10).

Every LLM call made by v2 is recorded with :func:`record`: one
``usage_events`` document plus increments on ``usage_daily/{org}_{yyyymmdd}``
and ``usage_monthly/{org}_{yyyymm}``. The quota check reads the single
monthly document, so it costs one read per request.

Quota source: ``orgs/{org}.quota.monthly_tokens``, else
``platform/config.default_quota.monthly_tokens`` (Firestore runtime
override), else ``usage.default_quota`` in platform-config.yaml, else
unlimited. Courses
created by v1 have no org; they are accounted under ``_unassigned`` and use
the platform default.

The limit comes from cached settings (up to 60 s stale on other
instances); the usage counter is always read fresh.

At 100% students are refused with HTTP 402; course staff keep service so
they can still prepare and grade. From 80% staff see a notice.
"""

from __future__ import annotations

import datetime as dt
import logging
from dataclasses import dataclass

from platform_config import get as cfg
from v2.llm import Usage
from v2.store import Store, utcnow

UNASSIGNED_ORG = "_unassigned"

QUOTA_EXHAUSTED_MESSAGE = ("This course's AI tutor budget for the month has been used up. "
                           "Please let your instructor know.")


def org_key(course: dict | None) -> str:
    return (course or {}).get("org_id") or UNASSIGNED_ORG


def month_key(now: dt.datetime | None = None) -> str:
    return (now or utcnow()).strftime("%Y%m")


def day_key(now: dt.datetime | None = None) -> str:
    return (now or utcnow()).strftime("%Y%m%d")


@dataclass(frozen=True)
class QuotaStatus:
    limit: int | None
    used: int

    @property
    def fraction(self) -> float:
        return self.used / self.limit if self.limit else 0.0

    @property
    def exhausted(self) -> bool:
        return self.limit is not None and self.used >= self.limit

    @property
    def warning(self) -> bool:
        return self.limit is not None and self.fraction >= cfg().usage.warn_fraction

    def notice(self) -> str | None:
        if not self.warning:
            return None
        return (f"This course's organisation has used {min(self.fraction, 1.0):.0%} of its monthly "
                f"AI budget ({self.used:,} of {self.limit:,} tokens).")


def _limit(quota: dict | None) -> int | None:
    v = (quota or {}).get("monthly_tokens")
    return int(v) if isinstance(v, (int, float)) and v >= 0 else None


async def quota_status(store: Store, course: dict) -> QuotaStatus:
    key = org_key(course)
    limit = None
    if key != UNASSIGNED_ORG:
        org = await store.get_org_cached(key)
        limit = _limit((org or {}).get("quota"))
    if limit is None:
        limit = _limit((await store.get_platform_config_cached()).get("default_quota"))
    if limit is None:
        limit = cfg().usage.default_quota.monthly_tokens
    if limit is None:
        return QuotaStatus(None, 0)
    month = await store.get_usage_month(key, month_key()) or {}
    return QuotaStatus(limit, int(month.get("total_tokens") or 0))


async def record(store: Store, *, course: dict, course_handle: str, user: str, purpose: str,
                 role: str, model: str | None, usage: Usage | None, **extra) -> None:
    """Append one usage event. Never raises: accounting must not break a reply."""
    try:
        u = usage or Usage()
        now = utcnow()
        key = org_key(course)
        event = {
            "ts": now, "expire_at": now + dt.timedelta(days=cfg().usage.event_retention_days),
            "org_id": key, "course_handle": course_handle, "user": user,
            "purpose": purpose, "role": role, "model": model or "",
            **u.to_dict(), **extra,
        }
        await store.record_usage(event, key, day_key(now), month_key(now))
    except Exception as e:  # noqa: BLE001
        logging.error("Failed to record usage (%s, %s): %s", course_handle, purpose, e)
