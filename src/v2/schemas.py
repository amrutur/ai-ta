"""Request bodies for v2 endpoints."""

from __future__ import annotations

import datetime as dt
import re
from typing import Any, Literal

from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator

_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_AID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")


_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _sha(v: str) -> str:
    v = (v or "").strip().lower().removeprefix("sha256:")
    if not _SHA256.match(v):
        raise ValueError("expected a sha256 hex digest")
    return v


class BlobFile(BaseModel):
    sha256: str
    size: int = Field(gt=0)
    content_type: str = Field(default="", max_length=100)
    name: str = Field(default="", max_length=255, description="Original file name (LiDAR is typed by extension)")

    @field_validator("sha256")
    @classmethod
    def _hex(cls, v: str) -> str:
        return _sha(v)


class BlobCheck(BaseModel):
    files: list[BlobFile] = Field(min_length=1, max_length=500)


class MediaLimitsSet(BaseModel):
    media_limits: dict[str, Any] | None = Field(
        description="Partial media_limits deep-merged over the platform defaults; null clears the override")


class BlobComplete(BaseModel):
    upload_id: str = Field(pattern=r"^[A-Za-z0-9_-]{8,64}$")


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


class Quota(BaseModel):
    monthly_tokens: int | None = Field(default=None, ge=0, description="None = unlimited")


class OrgUpdate(BaseModel):
    name: str | None = None
    status: Literal["pending", "active", "suspended"] | None = None
    plan: str | None = None
    quota: Quota | None = None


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


class CourseLink(BaseModel):
    label: str = Field(min_length=1, max_length=100)
    url: str = Field(min_length=1, max_length=2000)

    @field_validator("label")
    @classmethod
    def _label(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("a link needs a label")
        return v

    @field_validator("url")
    @classmethod
    def _url(cls, v: str) -> str:
        v = v.strip()
        if not re.match(r"^(https?://[^\s]+|mailto:[^\s]+)$", v, re.I):
            raise ValueError("links must start with https://, http:// or mailto:")
        return v


_PIP_SPEC = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9._,-]+\])?"
    r"((===?|~=|!=|<=?|>=?)[A-Za-z0-9.*+!-]+(,(===?|~=|!=|<=?|>=?)[A-Za-z0-9.*+!-]+)*)?$")


class CourseEnvironment(BaseModel):
    """The course's Python environment (ROLES §6): the kernel released
    notebooks ask for, the file students build it from, and the packages a
    Colab setup cell installs (None: no setup cell)."""
    kernel_name: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$",
                             description="As registered with ipykernel --name (lowercase)")
    display_name: str = Field(default="", max_length=100)
    file_name: Literal["environment.yml", "requirements.txt"] = "environment.yml"
    file: str = Field(default="", max_length=50_000, description="The environment file, for students to download")
    setup_url: str = Field(default="", max_length=2000, description="Setup instructions, e.g. the starter repository")
    colab_packages: list[str] | None = Field(default=None, max_length=60)

    @field_validator("setup_url")
    @classmethod
    def _setup_url(cls, v: str) -> str:
        v = v.strip()
        if v and not re.match(r"^https?://[^\s]+$", v, re.I):
            raise ValueError("the setup link must start with https:// or http://")
        return v

    @field_validator("colab_packages")
    @classmethod
    def _packages(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        out = []
        for p in (s.strip() for s in v):
            if not p:
                continue
            if not _PIP_SPEC.match(p):
                raise ValueError(f"{p!r} is not a package name with an optional version, like 'filterpy>=1.4.5'")
            out.append(p)
        return out


class CourseUpdate(BaseModel):
    course_name: str | None = Field(default=None, min_length=1, max_length=200)
    course_topics: str | None = None
    description: str | None = Field(default=None, max_length=20_000,
                                    description="Markdown shown on the course page")
    links: list[CourseLink] | None = Field(default=None, max_length=30)

    @field_validator("course_name")
    @classmethod
    def _name(cls, v: str | None) -> str | None:
        if v is not None and not v.strip():
            raise ValueError("the course needs a name")
        return v.strip() if v is not None else v
    enrollment_mode: Literal["open", "approval", "lti"] | None = None
    isactive_tutor: bool | None = None
    assessment_enabled: bool | None = Field(
        default=None, description="Hidden per-turn assessment for analytics (default on)")
    environment: CourseEnvironment | None = Field(default=None, description="Send null to remove it")
    regrade_requests_per_question: int | None = Field(
        default=None, ge=0, le=5, description="Regrade requests a student may make per question; 0 turns them off")


class JoinLinkSet(BaseModel):
    enabled: bool = True
    reissue: bool = Field(default=False, description="Replace the code; the old link stops working")


class AnnouncementCreate(BaseModel):
    text: str = Field(min_length=1, max_length=5000, description="Markdown")


class EnrollBody(BaseModel):
    code: str | None = Field(default=None, max_length=64, description="The course's join code, when it has one")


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
    kind: Literal["lab", "quiz", "practice"] | None = Field(
        default=None, description="Only for a new assignment; a re-upload keeps the kind and dates")

    @field_validator("assignment_id")
    @classmethod
    def aid(cls, v: str) -> str:
        if not _AID.match(v):
            raise ValueError("assignment_id: letters, digits, '_', '-', '.'; max 100 chars")
        return v


def _aware_dt(v: dt.datetime | None) -> dt.datetime | None:
    if v is not None and v.tzinfo is None:
        raise ValueError("give the time with a time zone, e.g. 2027-01-20T23:59:00+05:30")
    return v


class LatePolicy(BaseModel):
    mode: Literal["accept", "refuse", "penalty"] = "accept"
    penalty_percent_per_day: float = Field(default=0, ge=0, le=100)
    cutoff_days: float | None = Field(default=None, gt=0, le=365)


class AssignmentUpdate(BaseModel):
    """Only the fields sent change. ``open_at``, ``due_at`` and ``tutor`` may be
    sent as null: no open date, no due date, the tutor as the kind sets it."""
    title: str | None = None
    status: Literal["draft", "published", "closed"] | None = None
    allow_agents: bool | None = None
    kind: Literal["lab", "quiz", "practice"] | None = None
    tutor: bool | None = None
    open_at: dt.datetime | None = None
    due_at: dt.datetime | None = None
    late_policy: LatePolicy | None = None

    @field_validator("open_at", "due_at")
    @classmethod
    def _aware(cls, v):
        return _aware_dt(v)

    @model_validator(mode="after")
    def _order(self):
        if self.open_at and self.due_at and self.due_at <= self.open_at:
            raise ValueError("the due date must be after the open date")
        return self


class ProjectPart(BaseModel):
    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}$")
    title: str = Field(min_length=1, max_length=200)
    points: float = Field(gt=0, le=10_000)
    guidance: str = Field(default="", max_length=8000,
                          description="What you look for in this part; students see it")


class ProjectSave(BaseModel):
    """A project assignment (ARCHITECTURE §9.5): a brief and the parts it is marked on."""
    title: str = Field(min_length=1, max_length=200)
    brief: str = Field(default="", max_length=60_000, description="Markdown; students see it")
    parts: list[ProjectPart] = Field(min_length=1, max_length=20)
    publish: bool = False

    @model_validator(mode="after")
    def _unique(self):
        ids = [p.id for p in self.parts]
        if len(set(ids)) != len(ids):
            raise ValueError("each part needs its own id")
        return self


class PartMark(BaseModel):
    marks: float = Field(ge=0)
    feedback: str = Field(default="", max_length=20_000)


class ProjectMarks(BaseModel):
    parts: dict[str, PartMark]


class ExtensionSet(BaseModel):
    due_at: dt.datetime

    @field_validator("due_at")
    @classmethod
    def _aware(cls, v):
        return _aware_dt(v)


class ThreadOpen(BaseModel):
    question_id: str | None = Field(default=None, description="None = general thread for the assignment")


_CLIENTS = Literal["jupyterlab", "colab", "jupyter", "vscode", "mcp", "api", "console"]


_CELL_ID = r"^[A-Za-z0-9_-]{1,64}$"
_CELL_ROLES = Literal["instruction", "context", "prompt", "answer", "placeholder", "test", "marker", "chat",
                      "scratch"]


class WorkspaceCell(BaseModel):
    cell_id: str = Field(pattern=_CELL_ID)
    item_id: str | None = Field(default=None, max_length=200, description="From metadata.aita; omit for added cells")
    role: _CELL_ROLES | None = None
    cell_type: Literal["code", "markdown", "raw"] = "code"
    source: str = ""
    outputs_text: str = ""
    outputs_error: str = ""
    results: dict[str, Any] | None = Field(
        default=None, description="Instructor-defined structured outputs (aita_format.RESULT_MIME), "
                                  "e.g. device state or simulation metrics")
    blobs: list[str] = Field(default_factory=list, max_length=20,
                             description="sha256 of media in the cell's outputs, uploaded via blobs:check")

    @field_validator("blobs")
    @classmethod
    def _hex(cls, v: list[str]) -> list[str]:
        return [_sha(x) for x in v]


class WorkspaceSync(BaseModel):
    """Incremental workspace update (ARCHITECTURE §15.2): only changed cells."""
    base_rev: int = Field(default=0, ge=0)
    full: bool = Field(default=False, description="Replace the workspace (after a 409 resync)")
    cells: list[WorkspaceCell] = Field(default_factory=list, max_length=2000)
    removed: list[str] = Field(default_factory=list, max_length=2000)
    order: list[str] | None = Field(default=None, description="All cell ids in notebook order, when it changed")


class TutorMessage(BaseModel):
    message: str = Field(min_length=1, max_length=8000)
    attachments: list[str] = Field(default_factory=list, max_length=20,
                                   description="sha256 of uploaded blobs (images, video, audio, LiDAR)")

    @field_validator("attachments")
    @classmethod
    def _hex(cls, v: list[str]) -> list[str]:
        return list(dict.fromkeys(_sha(x) for x in v))

    workspace: WorkspaceSync | None = Field(
        default=None, description="Changed cells since the last sync; preferred over `notebook`")
    notebook: dict[str, Any] | None = Field(
        default=None, description="Fallback: the whole live notebook (.ipynb JSON)")
    client: _CLIENTS = "api"


class SubmissionCreate(BaseModel):
    notebook: dict[str, Any] | None = None
    from_workspace: bool = False
    client: _CLIENTS = "api"

    @model_validator(mode="after")
    def one_source(self):
        if (self.notebook is None) == (not self.from_workspace):
            raise ValueError("send either `notebook` or `from_workspace: true`")
        return self


class GradeRun(BaseModel):
    students: list[EmailStr] | None = Field(default=None, description="None = every submission")
    regrade: bool = False
    questions: list[str] | None = Field(default=None, max_length=200,
                                        description="Regrade only these questions (implies regrade)")
    replace_overrides: bool = Field(default=False, description="Let the AI grade replace staff changes")


class QuestionMark(BaseModel):
    marks: float = Field(ge=0)
    feedback: str | None = Field(default=None, max_length=20_000, description="None keeps the current feedback")
    reason: str = Field(default="", max_length=2000, description="Kept in the audit trail, not shown to the student")


class GradeAccept(BaseModel):
    students: list[EmailStr] | None = Field(default=None, description="None = every graded submission")


class RegradeRequestCreate(BaseModel):
    question_id: str = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=1, max_length=2000)

    @field_validator("reason")
    @classmethod
    def _reason(cls, v: str) -> str:
        if len(v.strip()) < 10:
            raise ValueError("say in a sentence or two why the mark should change")
        return v.strip()


class RegradeDecision(BaseModel):
    decision: Literal["accept", "decline"]
    marks: float | None = Field(default=None, ge=0, description="The new marks (accept)")
    feedback: str | None = Field(default=None, max_length=20_000, description="New feedback; None keeps it")
    note: str = Field(default="", max_length=2000, description="Shown to the student")
    release: bool = Field(default=False, description="Instructors: release the changed grade at once")


class GradeRelease(BaseModel):
    release: bool = True


# ---------------------------------------------------------------------------
# LTI registrations (platform admin)
# ---------------------------------------------------------------------------

def _lti_url(v: str) -> str:
    from urllib.parse import urlsplit
    u = urlsplit((v or "").strip())
    local = u.hostname in ("localhost", "127.0.0.1") or (u.hostname or "").endswith(".localhost")
    if u.scheme != "https" and not (u.scheme == "http" and local):
        raise ValueError("must be an https URL (http only for localhost)")
    if not u.hostname:
        raise ValueError("must be an absolute URL")
    return v.strip()


def _deployments(v: list[str] | None) -> list[str] | None:
    if v is None:
        return None
    out = []
    for d in v:
        d = str(d).strip()
        if not d or len(d) > 255:
            raise ValueError("deployment ids must be 1-255 characters")
        if d not in out:
            out.append(d)
    return out


def _domains(v: list[str] | None) -> list[str] | None:
    if v is None:
        return None
    out = []
    for d in v:
        d = str(d).strip().lower().lstrip("@")
        if d != "*" and not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", d):
            raise ValueError(f"not a domain: {d!r} (use '*' to trust every LMS email)")
        out.append(d)
    return out


class LtiRegistrationCreate(BaseModel):
    name: str = Field(default="", max_length=200, description="e.g. 'IISc Moodle'")
    issuer: str = Field(min_length=1, max_length=500, description="The platform's iss (its base URL)")
    client_id: str = Field(min_length=1, max_length=255)
    auth_login_url: str
    auth_token_url: str
    jwks_url: str
    deployment_ids: list[str] = Field(default_factory=list, max_length=100)
    org_id: str | None = Field(default=None, description="Courses created from launches go to this org")
    auth_audience: str | None = Field(default=None, max_length=500,
                                      description="aud for client assertions (default: auth_token_url)")
    email_domains: list[str] = Field(
        default_factory=list, max_length=50,
        description="LMS emails in these domains become AI-TA identities ('*' = any); others get synthetic ids")

    _urls = field_validator("auth_login_url", "auth_token_url", "jwks_url")(classmethod(lambda cls, v: _lti_url(v)))
    _deps = field_validator("deployment_ids")(classmethod(lambda cls, v: _deployments(v)))
    _doms = field_validator("email_domains")(classmethod(lambda cls, v: _domains(v)))

    @field_validator("issuer")
    @classmethod
    def _iss(cls, v: str) -> str:
        return v.strip()


class LtiRegistrationUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=200)
    auth_login_url: str | None = None
    auth_token_url: str | None = None
    jwks_url: str | None = None
    deployment_ids: list[str] | None = Field(default=None, max_length=100)
    org_id: str | None = None
    email_domains: list[str] | None = Field(default=None, max_length=50)
    auth_audience: str | None = Field(default=None, max_length=500)
    status: Literal["active", "disabled"] | None = None

    _urls = field_validator("auth_login_url", "auth_token_url", "jwks_url")(
        classmethod(lambda cls, v: v if v is None else _lti_url(v)))
    _deps = field_validator("deployment_ids")(classmethod(lambda cls, v: _deployments(v)))
    _doms = field_validator("email_domains")(classmethod(lambda cls, v: _domains(v)))
