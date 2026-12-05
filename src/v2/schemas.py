"""Request bodies for v2 endpoints."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, EmailStr, Field, field_validator

_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_AID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")


class OrgCreate(BaseModel):
    org_id: str = Field(description="Short slug, e.g. 'iisc'")
    name: str = Field(min_length=2, max_length=200)

    @field_validator("org_id")
    @classmethod
    def slug(cls, v: str) -> str:
        v = v.strip().lower()
        if not _SLUG.match(v):
            raise ValueError("org_id must be 2-63 chars: lowercase letters, digits, hyphens")
        return v


class OrgUpdate(BaseModel):
    name: str | None = None
    status: Literal["pending", "active", "suspended"] | None = None
    plan: str | None = None
    quota: dict[str, Any] | None = None


class PlatformAdminGrant(BaseModel):
    email: EmailStr
    grant: bool = True


class OrgMemberSet(BaseModel):
    role: Literal["instructor", "org_admin"] = "instructor"
    status: Literal["pending", "active", "removed"] = "active"


class CourseCreate(BaseModel):
    term_id: str = Field(min_length=1, max_length=40, description="e.g. '2026-jan'")
    course_id: str = Field(min_length=1, max_length=40, description="e.g. 'cp260'")
    course_name: str = Field(min_length=1, max_length=200)
    course_topics: str = ""
    institution_id: str | None = Field(default=None, description="Defaults to the org id")
    enrollment_mode: Literal["open", "approval", "lti"] = "approval"


class CourseUpdate(BaseModel):
    course_name: str | None = None
    course_topics: str | None = None
    enrollment_mode: Literal["open", "approval", "lti"] | None = None
    isactive_tutor: bool | None = None


class MemberSet(BaseModel):
    role: Literal["student", "ta", "instructor"] = "student"
    status: Literal["pending", "active", "removed"] = "active"
    name: str = ""


class RosterImport(BaseModel):
    csv: str = Field(description="CSV text with name and email columns (roll_no optional)")
    role: Literal["student", "ta"] = "student"


class AssignmentUpload(BaseModel):
    assignment_id: str
    notebook: dict[str, Any] = Field(description="Instructor (source) notebook as .ipynb JSON")
    title: str | None = None
    format: Literal["nbgrader", "otter", "legacy"] | None = None
    allow_agents: bool = False
    publish: bool = False

    @field_validator("assignment_id")
    @classmethod
    def aid(cls, v: str) -> str:
        if not _AID.match(v):
            raise ValueError("assignment_id: letters, digits, '_', '-', '.'; max 100 chars")
        return v


class AssignmentUpdate(BaseModel):
    title: str | None = None
    status: Literal["draft", "published", "closed"] | None = None
    allow_agents: bool | None = None
