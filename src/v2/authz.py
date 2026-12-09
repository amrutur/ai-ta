"""Identity, roles and authorization for the v2 API (ARCHITECTURE §5).

Roles
  platform: ``platform_admin`` (``ADMIN_EMAIL`` is always one; others via
            ``users/{email}.platform_roles``)
  org:      ``org_admin`` | ``instructor``  (orgs/{org}/members/{email})
  course:   ``student`` < ``ta`` < ``instructor``  (courses/{ch}/members/{email})

v1 compatibility: courses created by v1 have no ``members`` subcollection.
Their ``instructor_*`` / ``created_by`` fields count as an active instructor
membership, ``ta_*`` as TA, and a ``Students/{email}`` doc as an active
student. An explicit v2 member document always wins (so an instructor can
remove a legacy student by writing ``status: removed``).

Tokens: v2 issues HS256 JWTs with ``aud="aita-client"`` (device flow). v1
tokens (no ``aud``) are accepted too so existing Colab sessions keep working
against v2. Roles are never put in tokens; they are looked up per request.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from urllib.parse import urlsplit

import jwt
from fastapi import Depends, HTTPException, Request

import config
from platform_config import get as cfg
from v2.store import Store, norm_email

ROLE_RANK = {"student": 1, "ta": 2, "instructor": 3}
TOKEN_AUDIENCE = "aita-client"
TOKEN_ISSUER = "ai-ta"

_LEGACY_INSTRUCTOR_FIELDS = ("instructor_gmail", "instructor_email", "created_by")
_LEGACY_TA_FIELDS = ("ta_gmail", "ta_email")


@dataclass(frozen=True)
class Principal:
    email: str
    name: str
    platform_admin: bool


@dataclass(frozen=True)
class CourseAccess:
    course_handle: str
    role: str | None          # student | ta | instructor | None
    status: str | None        # active | pending | removed | None
    source: str | None        # manual | roster | lti | legacy | admin | open
    via_admin: bool = False

    @property
    def active(self) -> bool:
        return self.status == "active" and self.role is not None

    def at_least(self, role: str) -> bool:
        return self.active and ROLE_RANK[self.role] >= ROLE_RANK[role]


# ---------------------------------------------------------------------------
# Store dependency (overridden in tests)
# ---------------------------------------------------------------------------

def get_store() -> Store:
    return Store(config.db)


# ---------------------------------------------------------------------------
# Tokens
# ---------------------------------------------------------------------------

def issue_access_token(email: str, name: str, now: dt.datetime | None = None,
                       ttl: dt.timedelta | None = None) -> tuple[str, int]:
    now = now or dt.datetime.now(dt.UTC)
    ttl = ttl or dt.timedelta(hours=cfg().auth.access_token_ttl_hours)
    payload = {
        "sub": norm_email(email), "email": norm_email(email), "name": name,
        "aud": TOKEN_AUDIENCE, "iss": TOKEN_ISSUER,
        "iat": int(now.timestamp()), "exp": int((now + ttl).timestamp()),
    }
    return jwt.encode(payload, config.signing_secret_key, algorithm="HS256"), int(ttl.total_seconds())


def verify_bearer(token: str) -> dict:
    """Decode a v2 (aud=aita-client) or v1 (no aud) token. Raises 401."""
    try:
        claims = jwt.decode(token, config.signing_secret_key, algorithms=["HS256"],
                            options={"verify_aud": False, "require": ["exp"]})
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "Token has expired. Please sign in again.") from None
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Invalid authentication token. Please sign in again.") from None
    aud = claims.get("aud")
    if aud is not None and aud != TOKEN_AUDIENCE and TOKEN_AUDIENCE not in (aud if isinstance(aud, list) else []):
        raise HTTPException(401, "Token was not issued for this API.")
    email = norm_email(claims.get("email") or claims.get("sub"))
    if not email:
        raise HTTPException(401, "Token has no subject.")
    return {"email": email, "name": claims.get("name") or ""}


# ---------------------------------------------------------------------------
# Role resolution
# ---------------------------------------------------------------------------

async def is_platform_admin(store: Store, email: str) -> bool:
    email = norm_email(email)
    if email and email == norm_email(getattr(config, "admin_email", "")):
        return True
    user = await store.get_user(email)
    return bool(user and "platform_admin" in (user.get("platform_roles") or []))


async def resolve_course_access(store: Store, email: str, course_handle: str,
                                course: dict | None = None) -> CourseAccess:
    """Effective membership of *email* in *course_handle* (404 if no course)."""
    course = course if course is not None else await store.get_course(course_handle)
    if course is None:
        raise HTTPException(404, f"Course '{course_handle}' not found.")
    email = norm_email(email)
    member = await store.get_member(course_handle, email)
    if member is not None:
        return CourseAccess(course_handle, member.get("role"), member.get("status"), member.get("source"))
    if any(norm_email(course.get(f)) == email for f in _LEGACY_INSTRUCTOR_FIELDS if course.get(f)):
        return CourseAccess(course_handle, "instructor", "active", "legacy")
    if any(norm_email(course.get(f)) == email for f in _LEGACY_TA_FIELDS if course.get(f)):
        return CourseAccess(course_handle, "ta", "active", "legacy")
    if await store.legacy_student_exists(course_handle, email):
        return CourseAccess(course_handle, "student", "active", "legacy")
    return CourseAccess(course_handle, None, None, None)


def enrollment_mode(course: dict) -> str:
    """Courses created before v2 default to 'open' (v1 behaviour); v2 courses set it explicitly."""
    return course.get("enrollment_mode") or "open"


# ---------------------------------------------------------------------------
# FastAPI dependencies
# ---------------------------------------------------------------------------

async def current_principal(request: Request, store: Store = Depends(get_store)) -> Principal:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        ident = verify_bearer(auth[7:].strip())
    else:
        sess_user = request.session.get("user") if "session" in request.scope else None
        if not sess_user or not sess_user.get("email"):
            raise HTTPException(401, "Not signed in.")
        check_session_write(request)
        ident = {"email": norm_email(sess_user["email"]), "name": sess_user.get("name", "")}
    return Principal(ident["email"], ident["name"], await is_platform_admin(store, ident["email"]))


CONSOLE_HEADER = "X-AITA-Console"
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def check_session_write(request: Request) -> None:
    """Refuse cross-site writes made with the session cookie (ARCHITECTURE §12).

    A browser only sends the custom header from same-origin script (a cross-site
    page would need CORS, which the API does not grant), and the ``Origin``,
    when present, must be this service. Bearer-token calls never get here.
    """
    if request.method in _SAFE_METHODS:
        return
    if request.headers.get(CONSOLE_HEADER) != "1":
        raise HTTPException(403, "This request must come from the AI-TA console.")
    origin = request.headers.get("origin")
    if origin and origin != "null":
        if urlsplit(origin).netloc.lower() != (request.headers.get("host") or "").lower():
            raise HTTPException(403, "Cross-site request refused.")
    elif origin == "null":
        raise HTTPException(403, "Cross-site request refused.")


async def require_platform_admin(principal: Principal = Depends(current_principal)) -> Principal:
    if not principal.platform_admin:
        raise HTTPException(403, "Platform administrator access required.")
    return principal


def require_course_role(min_role: str):
    """Dependency factory: the caller must hold at least *min_role* in the
    course named by the ``course_handle`` path parameter (admins always pass)."""
    if min_role not in ROLE_RANK:
        raise ValueError(min_role)

    async def dep(course_handle: str, principal: Principal = Depends(current_principal),
                  store: Store = Depends(get_store)) -> CourseAccess:
        course = await store.get_course(course_handle)
        if course is None:
            raise HTTPException(404, f"Course '{course_handle}' not found.")
        if principal.platform_admin:
            return CourseAccess(course_handle, "instructor", "active", "admin", via_admin=True)
        access = await resolve_course_access(store, principal.email, course_handle, course)
        if access.status == "pending":
            raise HTTPException(403, "Your enrollment in this course is awaiting instructor approval.")
        if not access.at_least(min_role):
            raise HTTPException(403, f"This action requires the '{min_role}' role in this course.")
        return access

    return dep


@dataclass(frozen=True)
class OrgAccess:
    org_id: str
    role: str            # org_admin | instructor
    org: dict
    via_admin: bool = False


def require_org_role(*roles: str):
    """Dependency factory: the caller must be an *active* member of the org in
    the ``org_id`` path parameter with one of *roles*, and the org itself must
    be active. Platform admins always pass (as org_admin)."""

    async def dep(org_id: str, principal: Principal = Depends(current_principal),
                  store: Store = Depends(get_store)) -> OrgAccess:
        org = await store.get_org(org_id)
        if org is None:
            raise HTTPException(404, f"Organisation '{org_id}' not found.")
        if principal.platform_admin:
            return OrgAccess(org_id, "org_admin", org, via_admin=True)
        m = await store.get_org_member(org_id, principal.email)
        if not m or m.get("status") != "active" or m.get("role") not in roles:
            raise HTTPException(403, "You do not have the required role in this organisation.")
        if org.get("status") != "active":
            raise HTTPException(403, "This organisation is awaiting approval by the platform operator.")
        return OrgAccess(org_id, m["role"], org)

    return dep
