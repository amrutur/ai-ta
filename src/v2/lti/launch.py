"""LTI 1.3 launch validation and mapping (ARCHITECTURE §7, §12).

``verify_launch`` checks, in order: the login ``state`` (single use, not
expired), the registration (issuer + client id, active), the signature
against the platform JWKS, ``iss``/``aud``/``azp``, ``exp``/``iat`` within
``lti.clock_skew_s``, the nonce (matches the state, single use), the LTI
version, and that the deployment id is registered. Anything wrong raises
:class:`LaunchError` and nothing is written except the consumed state.

Mapping:

* user: ``(iss, sub)`` → ``lti_users/{hash}`` → email. The LMS email is used
  only when its domain is in the registration's ``email_domains`` (``*``
  trusts any) and it is not a platform admin; otherwise a stable synthetic
  ``lti-{hash}@lti.local`` id.
* context: ``(iss, deployment_id, context.id)`` → ``lti_contexts/{hash}``.
* roles: LIS context roles → ``instructor`` / ``ta`` / ``student`` / none.
"""

from __future__ import annotations

import datetime as dt
import hashlib
from dataclasses import dataclass, field

import jwt

from platform_config import get as cfg
from v2.lti.jwks import JwksError, PlatformJwks
from v2.store import Store, norm_email, utcnow

CLAIM = "https://purl.imsglobal.org/spec/lti/claim/"
AGS_CLAIM = "https://purl.imsglobal.org/spec/lti-ags/claim/endpoint"
NRPS_CLAIM = "https://purl.imsglobal.org/spec/lti-nrps/claim/namesroleservice"
DL_CLAIM = "https://purl.imsglobal.org/spec/lti-dl/claim/"
DL_SETTINGS = DL_CLAIM + "deep_linking_settings"
MEMBERSHIP = "http://purl.imsglobal.org/vocab/lis/v2/membership"
RESOURCE_LINK = "LtiResourceLinkRequest"
DEEP_LINKING = "LtiDeepLinkingRequest"
ALGORITHMS = ["RS256", "RS384", "RS512"]
SYNTHETIC_DOMAIN = "lti.local"


class LaunchError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def _hash(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


def user_key(iss: str, sub: str) -> str:
    return _hash(iss, sub)


def context_key(iss: str, deployment_id: str, context_id: str) -> str:
    return _hash(iss, deployment_id, context_id)


def registration_id(issuer: str, client_id: str) -> str:
    return _hash(issuer, client_id)[:20]


# ---------------------------------------------------------------------------
# Roles
# ---------------------------------------------------------------------------

def course_role(roles: list[str]) -> str | None:
    """LIS context roles → course role. A TeachingAssistant sub-role of
    Instructor means TA, even though the principal Instructor role comes too.
    Institution roles (``…/institution/person#Administrator``) grant nothing."""
    names = set()
    for r in roles or []:
        r = str(r)
        if r.startswith(MEMBERSHIP + "/"):            # sub-role: …/membership/Instructor#TeachingAssistant
            principal, _, sub = r[len(MEMBERSHIP) + 1:].partition("#")
            names.add(f"{principal}#{sub}")
        elif r.startswith(MEMBERSHIP + "#"):
            names.add(r.split("#", 1)[1])
        elif "/" not in r and "#" not in r:           # short context role names ("Instructor")
            names.add(r)
    if "Instructor#TeachingAssistant" in names or "TeachingAssistant" in names:
        return "ta"
    if "Instructor" in names:
        return "instructor"
    if "Learner" in names or any(n.startswith("Learner#") for n in names):
        return "student"
    return None


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

@dataclass
class Launch:
    registration: dict
    claims: dict
    issuer: str
    sub: str
    deployment_id: str
    message_type: str
    target_link_uri: str = ""
    context: dict = field(default_factory=dict)
    roles: list[str] = field(default_factory=list)

    @property
    def role(self) -> str | None:
        return course_role(self.roles)

    @property
    def name(self) -> str:
        c = self.claims
        return str(c.get("name") or " ".join(x for x in (c.get("given_name"), c.get("family_name")) if x) or "")

    @property
    def context_id(self) -> str:
        return str(self.context.get("id") or "")

    @property
    def context_key(self) -> str:
        return context_key(self.issuer, self.deployment_id, self.context_id)

    @property
    def custom(self) -> dict:
        v = self.claims.get(CLAIM + "custom")
        return v if isinstance(v, dict) else {}

    @property
    def deep_linking(self) -> dict:
        v = self.claims.get(DL_SETTINGS)
        return v if isinstance(v, dict) else {}

    @property
    def lineitem(self) -> str:
        ags = self.claims.get(AGS_CLAIM) or {}
        return str(ags.get("lineitem") or "") if isinstance(ags, dict) else ""

    def services(self) -> dict:
        """AGS and NRPS endpoints, recorded on the context for phase 6."""
        out = {}
        nrps = self.claims.get(NRPS_CLAIM) or {}
        if isinstance(nrps, dict) and nrps.get("context_memberships_url"):
            out["nrps_url"] = nrps["context_memberships_url"]
        ags = self.claims.get(AGS_CLAIM) or {}
        if isinstance(ags, dict):
            if ags.get("lineitems"):
                out["ags_lineitems_url"] = ags["lineitems"]
            if ags.get("scope"):
                out["ags_scopes"] = list(ags["scope"])
        return out


def _as_aware(t: dt.datetime) -> dt.datetime:
    return t if t.tzinfo else t.replace(tzinfo=dt.UTC)


async def verify_launch(store: Store, platform_keys: PlatformJwks, id_token: str, state: str,
                        state_cookie_ok: bool = True) -> Launch:
    if not id_token or not state:
        raise LaunchError(400, "The launch is missing id_token or state.")
    st = await store.pop_lti_state(state)
    if st is None:
        raise LaunchError(400, "Unknown or already used launch state. Open the activity from your LMS again.")
    if utcnow() > _as_aware(st["expires_at"]):
        raise LaunchError(400, "The launch took too long. Open the activity from your LMS again.")
    if not state_cookie_ok:
        raise LaunchError(400, "This launch did not start in this browser. Open the activity from your LMS again.")

    try:
        header = jwt.get_unverified_header(id_token)
        unverified = jwt.decode(id_token, options={"verify_signature": False})
    except jwt.InvalidTokenError:
        raise LaunchError(400, "The launch token is malformed.") from None
    iss = str(unverified.get("iss") or "")
    if iss != st.get("issuer"):
        raise LaunchError(401, "The launch token's issuer does not match the login request.")
    reg = await store.get_lti_registration(st["reg_id"])
    if reg is None or reg.get("status", "active") != "active":
        raise LaunchError(403, "This LMS registration is not active.")
    client_id = reg["client_id"]
    if header.get("alg") not in ALGORITHMS:
        raise LaunchError(401, "The launch token uses an unsupported signature algorithm.")

    try:
        key = await platform_keys.key(reg["jwks_url"], header.get("kid"))
    except JwksError as e:
        raise LaunchError(401, str(e)) from None
    try:
        claims = jwt.decode(
            id_token, key=key, algorithms=ALGORITHMS, audience=client_id, issuer=reg["issuer"],
            leeway=cfg().lti.clock_skew_s, options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"]})
    except jwt.ExpiredSignatureError:
        raise LaunchError(401, "The launch token has expired.") from None
    except jwt.ImmatureSignatureError:
        raise LaunchError(401, "The launch token was issued in the future (check the LMS clock).") from None
    except jwt.InvalidAudienceError:
        raise LaunchError(401, "The launch token was not issued for this tool.") from None
    except jwt.InvalidSignatureError:
        raise LaunchError(401, "The launch token's signature is not valid.") from None
    except jwt.InvalidTokenError as e:
        raise LaunchError(401, f"The launch token is not valid ({type(e).__name__}).") from None

    aud = claims["aud"]
    azp = claims.get("azp")
    if (isinstance(aud, list) and len(aud) > 1 and not azp) or (azp and azp != client_id):
        raise LaunchError(401, "The launch token's authorized party (azp) is not this tool.")
    if claims["nonce"] != st.get("nonce"):
        raise LaunchError(401, "The launch token's nonce does not match the login request.")
    skew = dt.timedelta(seconds=cfg().lti.clock_skew_s)
    expire = dt.datetime.fromtimestamp(int(claims["exp"]), dt.UTC) + skew
    if not await store.claim_lti_nonce(_hash(iss, claims["nonce"]), expire):
        raise LaunchError(401, "This launch was already used. Open the activity from your LMS again.")
    if claims.get(CLAIM + "version") != "1.3.0":
        raise LaunchError(400, "Only LTI 1.3.0 launches are supported.")
    deployment = str(claims.get(CLAIM + "deployment_id") or "")
    if not deployment or deployment not in (reg.get("deployment_ids") or []):
        raise LaunchError(403, f"Deployment {deployment!r} is not registered for this LMS. "
                               "Ask the AI-TA platform operator to add it.")
    context = claims.get(CLAIM + "context")
    roles = claims.get(CLAIM + "roles")
    return Launch(registration=reg, claims=claims, issuer=iss, sub=str(claims["sub"]), deployment_id=deployment,
                  message_type=str(claims.get(CLAIM + "message_type") or ""),
                  target_link_uri=str(claims.get(CLAIM + "target_link_uri") or st.get("target_link_uri") or ""),
                  context=context if isinstance(context, dict) else {},
                  roles=[str(r) for r in roles] if isinstance(roles, list) else [])


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------

def email_trusted(email: str, domains: list[str]) -> bool:
    if not email or "@" not in email:
        return False
    dom = email.rsplit("@", 1)[1]
    return any(d == "*" or dom == d.lower().lstrip("@") for d in domains or [])


async def map_identity(store: Store, reg: dict, iss: str, sub: str, lms_email: str, name: str,
                       is_admin) -> str:
    """The AI-TA email for LMS user (iss, sub), creating the mapping on first
    sight. *is_admin* is ``async (email) -> bool``; LMS-asserted admin emails
    are not taken (platform admins sign in with Google)."""
    key = user_key(iss, sub)
    doc = await store.get_lti_user(key)
    lms_email = norm_email(lms_email)
    now = utcnow()
    if doc and doc.get("email"):
        email = doc["email"]
    else:
        trusted = email_trusted(lms_email, reg.get("email_domains") or [])
        email = lms_email if trusted and not await is_admin(lms_email) else f"lti-{key[:20]}@{SYNTHETIC_DOMAIN}"
    fields = {"issuer": iss, "sub": sub, "email": email, "lms_email": lms_email, "reg_id": reg.get("reg_id"),
              "synthetic": email.endswith("@" + SYNTHETIC_DOMAIN), "seen_at": now,
              **({"name": name} if name else {}), **({} if doc else {"created_at": now})}
    if not doc or any(doc.get(k) != v for k, v in fields.items() if k != "seen_at"):
        await store.put_lti_user(key, fields)
    return email


async def resolve_user(store: Store, launch: Launch, is_admin) -> tuple[str, str]:
    email = await map_identity(store, launch.registration, launch.issuer, launch.sub,
                               launch.claims.get("email") or "", launch.name, is_admin)
    await store.touch_user(email, launch.name)
    return email, launch.name


async def apply_role(store: Store, ch: str, course: dict, email: str, name: str, role: str | None,
                     iss: str, sub: str):
    """Make the course membership reflect an LMS role. Never lowers an active
    role granted in AI-TA (manual, roster, legacy) and never re-activates a
    member staff removed (one the roster sync removed comes back); records the
    LMS id either way (AGS needs it)."""
    from v2.authz import ROLE_RANK, resolve_course_access
    access = await resolve_course_access(store, email, ch, course)
    if role is None:
        return access
    member = await store.get_member(ch, email) or {}
    if access.status == "removed" and member.get("removed_by") != "lms":
        return access                     # removed by staff in AI-TA: the LMS cannot undo that
    ids = {"lti_sub": sub, "lti_issuer": iss}
    if (access.active and access.source == "lti" and access.role == role
            and all(member.get(k) == v for k, v in ids.items())):
        return access                     # nothing changed: no write
    keep = access.active and access.source not in ("lti", None) and ROLE_RANK[access.role] >= ROLE_RANK[role]
    if keep:
        if access.source != "legacy":
            await store.update_member(ch, email, ids)
        else:
            await store.set_member(ch, email, access.role, "active", "legacy", name=name, extra=ids)
        return access
    await store.set_member(ch, email, role, "active", "lti", name=name, extra={**ids, "removed_by": None})
    return await resolve_course_access(store, email, ch, course)
