"""Institution (org) policies, set by the org admin (ROLES.md §3, console step 3).

Stored on ``orgs/{org}.policies``; missing keys take the defaults below.

- ``course_defaults``: the enrollment mode and tutor switch a new course starts
  with, unless its creator chooses otherwise.
- ``allow_student_agents``: when false, no assignment in the org's courses may
  let students use their own AI agents (``allow_agents``, ARCHITECTURE §8.5).
- ``media_limits``: a partial override between the platform's limits and a
  course's own; it may only lower the platform's (types: a subset).
- ``email_domains``: the institution's domains; members outside them are
  flagged in the console.

Model choice is not here yet: v2 courses cannot pick a model (``ai_model`` is
v1 only), so there is nothing to restrict.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from v2.media import effective_limits

_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class CourseDefaults(BaseModel):
    enrollment_mode: Literal["open", "approval"] = "approval"
    isactive_tutor: bool = True


class OrgPolicies(BaseModel):
    course_defaults: CourseDefaults = Field(default_factory=CourseDefaults)
    allow_student_agents: bool = True
    media_limits: dict[str, Any] | None = None
    email_domains: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("email_domains")
    @classmethod
    def domains(cls, v: list[str]) -> list[str]:
        out = []
        for d in v:
            d = d.strip().lower().lstrip("@")
            if not d:
                continue
            if not _DOMAIN.match(d):
                raise ValueError(f"'{d}' is not a domain name.")
            if d not in out:
                out.append(d)
        return out


def policies_of(org: dict | None) -> OrgPolicies:
    """The org's policies with defaults filled in (bad stored data falls back to defaults)."""
    try:
        return OrgPolicies.model_validate((org or {}).get("policies") or {})
    except ValueError:
        return OrgPolicies()


async def check_agents_allowed(store, course_handle: str) -> None:
    """403 if the course's org forbids students' own AI agents."""
    from fastapi import HTTPException

    course = await store.get_course_cached(course_handle) or {}
    org = await store.get_org_cached(course["org_id"]) if course.get("org_id") else None
    if org is not None and not policies_of(org).allow_student_agents:
        raise HTTPException(403, "Your institution does not allow students to use their own AI agents.")


def media_problems(platform_doc: dict | None, override: dict | None) -> list[str]:
    """Why *override* would raise a platform limit (empty if it only lowers them)."""
    if not override:
        return []
    platform = effective_limits(platform_doc, None).model_dump()
    mine = effective_limits(platform_doc, None, org={"policies": {"media_limits": override}}).model_dump()
    problems = []

    def compare(path: str, p: Any, m: Any) -> None:
        if isinstance(p, dict):
            for k in p:
                compare(f"{path}.{k}" if path else k, p[k], m.get(k))
        elif isinstance(p, list):
            extra = sorted(set(m or []) - set(p))
            if extra:
                problems.append(f"{path}: the platform does not allow {', '.join(extra)}")
        elif isinstance(p, (int, float)) and not isinstance(p, bool):
            if m is None or m > p:
                problems.append(f"{path}: at most {p} (the platform's limit)")
        elif p is None and m is not None:
            pass                                  # the platform sets no limit; any value lowers it
    compare("", platform, mine)
    return problems
