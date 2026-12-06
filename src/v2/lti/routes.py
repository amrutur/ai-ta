"""LTI 1.3 endpoints (ARCHITECTURE §7).

Tool (called by the LMS and the browser):
  ``GET|POST /v2/lti/login``  OIDC third-party login initiation
  ``POST /v2/lti/launch``     id_token launch (resource link)
  ``POST /v2/lti/setup``      instructor creates or links a course for a new LMS context
  ``GET /v2/lti/jwks``        tool public keys
  ``GET /v2/lti/config``      the URLs to enter in the LMS

Platform admin:
  ``/v2/platform/lti/registrations`` create, list, read, update

A launch signs the user in to the browser session (so the device-flow
activation page needs no Google sign-in) and shows a one-time *connect key*:
an already-approved device code that a notebook client redeems at
``POST /v2/auth/token`` like any other.
"""

from __future__ import annotations

import datetime as dt
import html
import logging
import os
import secrets
from urllib.parse import urlencode, urlsplit

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import ValidationError

import config
from platform_config import get as cfg
from v2 import device_auth
from v2.authz import (
    TOKEN_ISSUER,
    Principal,
    get_store,
    is_platform_admin,
    require_platform_admin,
    resolve_course_access,
)
from v2.lti import ags, services
from v2.lti import keys as tool_keys
from v2.lti.jwks import PlatformJwks, get_platform_jwks
from v2.lti.launch import (
    CLAIM,
    DEEP_LINKING,
    DL_CLAIM,
    RESOURCE_LINK,
    Launch,
    LaunchError,
    apply_role,
    registration_id,
    resolve_user,
    verify_launch,
)
from v2.routes_orgs import new_course
from v2.schemas import CourseCreate, LtiRegistrationCreate, LtiRegistrationUpdate
from v2.store import Store, utcnow

router = APIRouter(tags=["v2 lti"])

SETUP_AUDIENCE = "aita-lti-setup"
_page = device_auth._page


def public_base(request: Request) -> str:
    """The tool's public origin: ``AITA_PUBLIC_URL``, else the request's (with
    the scheme the proxy saw, since Cloud Run terminates TLS)."""
    env = os.environ.get("AITA_PUBLIC_URL", "").rstrip("/")
    if env:
        return env
    base = str(request.base_url).rstrip("/")
    if request.headers.get("x-forwarded-proto") == "https" and base.startswith("http://"):
        base = "https://" + base[7:]
    return base


def _state_cookie(state: str) -> str:
    return f"aita_lti_{state}"


def _error_page(status: int, message: str) -> HTMLResponse:
    return _page(f"<h2>AI-TA could not open this activity</h2><p>{html.escape(message)}</p>", status=status)


# ---------------------------------------------------------------------------
# Registrations (platform admin)
# ---------------------------------------------------------------------------

@router.post("/platform/lti/registrations", status_code=201)
async def create_registration(body: LtiRegistrationCreate, principal: Principal = Depends(require_platform_admin),
                              store: Store = Depends(get_store)):
    reg_id = registration_id(body.issuer, body.client_id)
    if await store.get_lti_registration(reg_id) is not None:
        raise HTTPException(409, f"A registration for this issuer and client id already exists ({reg_id}).")
    if body.org_id and await store.get_org(body.org_id) is None:
        raise HTTPException(404, f"Organisation '{body.org_id}' not found.")
    doc = {**body.model_dump(), "reg_id": reg_id, "status": "active",
           "created_by": principal.email, "created_at": utcnow()}
    await store.put_lti_registration(reg_id, doc)
    return doc


@router.get("/platform/lti/registrations")
async def list_registrations(_: Principal = Depends(require_platform_admin), store: Store = Depends(get_store)):
    regs = await store.list_lti_registrations()
    return {"registrations": sorted(regs, key=lambda r: (r.get("issuer", ""), r.get("client_id", "")))}


async def _registration(store: Store, reg_id: str) -> dict:
    reg = await store.get_lti_registration(reg_id)
    if reg is None:
        raise HTTPException(404, f"LTI registration '{reg_id}' not found.")
    return reg


@router.get("/platform/lti/registrations/{reg_id}")
async def get_registration(reg_id: str, _: Principal = Depends(require_platform_admin),
                           store: Store = Depends(get_store)):
    return await _registration(store, reg_id)


@router.patch("/platform/lti/registrations/{reg_id}")
async def update_registration(reg_id: str, body: LtiRegistrationUpdate,
                              principal: Principal = Depends(require_platform_admin),
                              store: Store = Depends(get_store)):
    await _registration(store, reg_id)
    fields = body.model_dump(exclude_unset=True)
    if fields.get("org_id") and await store.get_org(fields["org_id"]) is None:
        raise HTTPException(404, f"Organisation '{fields['org_id']}' not found.")
    if fields:
        await store.update_lti_registration(reg_id, {**fields, "updated_by": principal.email,
                                                     "updated_at": utcnow()})
    return await _registration(store, reg_id)


# ---------------------------------------------------------------------------
# Tool keys and configuration
# ---------------------------------------------------------------------------

@router.get("/lti/jwks")
async def jwks():
    return tool_keys.jwks()


@router.get("/lti/config")
async def tool_config(request: Request):
    base = public_base(request)
    return {"title": "AI-TA", "domain": urlsplit(base).hostname,
            "initiate_login_uri": f"{base}/v2/lti/login", "target_link_uri": f"{base}/v2/lti/launch",
            "redirect_uris": [f"{base}/v2/lti/launch"], "jwks_uri": f"{base}/v2/lti/jwks",
            "messages": [RESOURCE_LINK, DEEP_LINKING],
            "scopes": [services.SCOPE_LINEITEM, services.SCOPE_LINEITEM_RO, services.SCOPE_SCORE,
                       services.SCOPE_NRPS]}


# ---------------------------------------------------------------------------
# OIDC login initiation
# ---------------------------------------------------------------------------

async def _params(request: Request) -> dict:
    params = dict(request.query_params)
    if request.method == "POST":
        params.update({k: v for k, v in (await request.form()).items() if isinstance(v, str)})
    return params


@router.api_route("/lti/login", methods=["GET", "POST"], response_class=HTMLResponse)
async def login(request: Request, store: Store = Depends(get_store)):
    p = await _params(request)
    iss, login_hint, target = p.get("iss", ""), p.get("login_hint", ""), p.get("target_link_uri", "")
    if not iss or not login_hint or not target:
        return _error_page(400, "The LMS login request is missing iss, login_hint or target_link_uri.")
    regs = [r for r in await store.list_lti_registrations(iss) if r.get("status", "active") == "active"]
    if p.get("client_id"):
        regs = [r for r in regs if r.get("client_id") == p["client_id"]]
    if not regs:
        return _error_page(400, "This LMS is not registered with AI-TA. Ask the AI-TA platform operator to register it.")
    if len(regs) > 1:
        return _error_page(400, "Several AI-TA registrations match this LMS; it must send client_id.")
    reg = regs[0]
    dep = p.get("lti_deployment_id")
    if dep and dep not in (reg.get("deployment_ids") or []):
        return _error_page(403, f"Deployment {dep!r} is not registered for this LMS. "
                                "Ask the AI-TA platform operator to add it.")
    base = public_base(request)
    if urlsplit(target).netloc != urlsplit(base).netloc:
        return _error_page(400, "The activity's target link is not an AI-TA URL.")

    state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    ttl = cfg().lti.state_ttl_s
    await store.put_lti_state(state, {"nonce": nonce, "issuer": iss, "reg_id": reg["reg_id"],
                                      "target_link_uri": target,
                                      "expires_at": utcnow() + dt.timedelta(seconds=ttl)})
    query = {"scope": "openid", "response_type": "id_token", "response_mode": "form_post", "prompt": "none",
             "client_id": reg["client_id"], "redirect_uri": f"{base}/v2/lti/launch",
             "login_hint": login_hint, "state": state, "nonce": nonce}
    if p.get("lti_message_hint"):
        query["lti_message_hint"] = p["lti_message_hint"]
    url = reg["auth_login_url"]
    resp = RedirectResponse(url + ("&" if "?" in url else "?") + urlencode(query), status_code=302)
    secure = base.startswith("https://")
    resp.set_cookie(_state_cookie(state), "1", max_age=ttl, httponly=True, secure=secure,
                    samesite="none" if secure else "lax", path="/v2/lti/")
    return resp


# ---------------------------------------------------------------------------
# Launch
# ---------------------------------------------------------------------------

@router.post("/lti/launch", response_class=HTMLResponse)
async def launch(request: Request, store: Store = Depends(get_store),
                 platform_keys: PlatformJwks = Depends(get_platform_jwks)):
    form = await request.form()
    id_token, state = str(form.get("id_token") or ""), str(form.get("state") or "")
    if form.get("error"):
        return _error_page(400, f"The LMS refused the launch: {form.get('error_description') or form.get('error')}")
    cookie_ok = not cfg().lti.require_state_cookie or request.cookies.get(_state_cookie(state)) == "1"
    try:
        ln = await verify_launch(store, platform_keys, id_token, state, state_cookie_ok=cookie_ok)
    except LaunchError as e:
        logging.warning("LTI launch refused: %s", e.message)
        return _error_page(e.status, e.message)
    if ln.message_type not in (RESOURCE_LINK, DEEP_LINKING):
        return _error_page(400, f"Unsupported LTI message type {ln.message_type!r}.")
    if not ln.context_id:
        return _error_page(400, "The launch has no course context; open AI-TA from inside a course.")

    email, name = await resolve_user(store, ln, lambda e: is_platform_admin(store, e))
    request.session["user"] = {"email": email, "name": name, "via": "lti"}
    ctx = await store.get_lti_context(ln.context_key)
    if ln.message_type == DEEP_LINKING and ln.role != "instructor":
        return _error_page(403, "Only instructors can add AI-TA activities.")
    if ctx and ctx.get("course_handle"):
        ch = ctx["course_handle"]
        fresh = {**ln.services(), "context_title": ln.context.get("title", "")}
        if any(ctx.get(k) != v for k, v in fresh.items()):
            await store.put_lti_context(ln.context_key, fresh)
        aid = _assignment_id(ln.custom)
        if aid and ln.lineitem:
            await ags.record_lineitem(store, ch, aid, ln.context_key, ln.lineitem)
        if ln.message_type == DEEP_LINKING:
            await apply_role(store, ch, await store.get_course(ch) or {}, email, name, ln.role, ln.issuer, ln.sub)
            resp = await _picker(request, store, ch, ln.registration, ln.deployment_id, ln.deep_linking, email)
        else:
            resp = await _enter_course(store, ch, email, name, ln.role, ln.issuer, ln.sub, ln.custom)
    else:
        resp = await _unmapped(request, store, ln, email, name)
    resp.delete_cookie(_state_cookie(state), path="/v2/lti/")
    return resp


async def _enter_course(store: Store, ch: str, email: str, name: str, role: str | None,
                        iss: str, sub: str, custom: dict) -> HTMLResponse:
    course = await store.get_course(ch)
    if course is None:
        return _error_page(404, "The AI-TA course for this LMS course no longer exists. Ask your instructor.")
    access = await apply_role(store, ch, course, email, name, role, iss, sub)
    title = html.escape(course.get("course_name") or ch)
    if access.status == "removed":
        return _page(f"<h2>{title}</h2><p>You were removed from this course in AI-TA. "
                     "Contact the instructor.</p>", status=403)
    if not access.active:
        return _page(f"<h2>{title}</h2><p>Your LMS role in this course does not include AI-TA access.</p>",
                     status=403)
    key = await _connect_key(store, email, name)
    who = "your LMS account" if email.endswith("@lti.local") else html.escape(email)
    assignment = ""
    aid = _assignment_id(custom)
    if aid:
        a = await store.get_assignment(ch, aid)
        if a is not None:
            assignment = (f"<p>Assignment: <b>{html.escape(a.get('title') or aid)}</b> "
                          f"(<code>{html.escape(aid)}</code>)</p>")
    mins = max(1, int(device_auth.device_code_ttl().total_seconds() // 60))
    staff = (f'<p class="muted">Course handle: <code>{html.escape(ch)}</code></p>'
             if access.at_least("ta") else "")
    return _page(f"""<h2>{title}</h2>
<p>Signed in to AI-TA as {who} ({html.escape(access.role)}).</p>{assignment}
<h3>Connect your notebook</h3>
<p>In your notebook's AI-TA sign-in, paste this connect key:</p>
<p><input id="key" readonly size="48" value="{html.escape(key)}"> <button onclick="navigator.clipboard.writeText(document.getElementById('key').value);this.textContent='Copied'">Copy</button></p>
<p class="muted">The key works once, within {mins} minutes. Open the activity from your LMS again for a new one.
If your notebook shows a sign-in code instead, enter it at <a href="/v2/auth/activate">/v2/auth/activate</a> in this browser.</p>
{staff}""")


def _assignment_id(custom: dict) -> str:
    return str(custom.get("assignment_id") or custom.get("aita_assignment") or "")


async def _connect_key(store: Store, email: str, name: str) -> str:
    """An approved device code: the notebook client redeems it at /v2/auth/token."""
    code = secrets.token_urlsafe(32)
    now = utcnow()
    for _ in range(5):
        user_code = device_auth._new_user_code()
        if not await store.user_code_exists(user_code):
            break
    await store.create_device_code(device_auth._hash(code), user_code, {
        "status": "approved", "client": "lti-launch", "email": email, "name": name, "created_at": now,
        "approved_at": now, "expires_at": now + device_auth.device_code_ttl(),
        "interval": device_auth.poll_interval(), "last_poll": None})
    return code


# ---------------------------------------------------------------------------
# Unmapped contexts: an instructor creates or links a course
# ---------------------------------------------------------------------------

def _ticket(ln: Launch, email: str, name: str) -> str:
    now = utcnow()
    return jwt.encode({
        "aud": SETUP_AUDIENCE, "iss": TOKEN_ISSUER, "iat": int(now.timestamp()),
        "exp": int((now + dt.timedelta(seconds=cfg().lti.setup_ticket_ttl_s)).timestamp()),
        "email": email, "name": name, "reg_id": ln.registration["reg_id"], "lti_iss": ln.issuer, "sub": ln.sub,
        "deployment_id": ln.deployment_id, "context": {k: ln.context.get(k, "") for k in ("id", "label", "title")},
        "context_key": ln.context_key, "services": ln.services(), "custom": ln.custom,
        "deep_linking": ln.deep_linking if ln.message_type == DEEP_LINKING else None,
    }, config.signing_secret_key, algorithm="HS256")


async def _linkable(store: Store, email: str, org_id: str | None) -> list[dict]:
    out = []
    for ch, idx in sorted((await store.list_user_course_index(email)).items()):
        if idx.get("role") != "instructor" or idx.get("status") != "active":
            continue
        course = await store.get_course(ch)
        if course and (not org_id or course.get("org_id") == org_id):
            out.append(course)
    return out


async def _unmapped(request: Request, store: Store, ln: Launch, email: str, name: str) -> HTMLResponse:
    title = html.escape(ln.context.get("title") or ln.context.get("label") or "this course")
    if ln.role != "instructor":
        return _page(f"<h2>{title}</h2><p>This course is not set up in AI-TA yet. "
                     "Ask your instructor to open the AI-TA activity from the LMS first.</p>", status=409)
    org_id = ln.registration.get("org_id")
    courses = await _linkable(store, email, org_id)
    ticket = html.escape(_ticket(ln, email, name))
    parts = [f"<h2>Set up AI-TA for {title}</h2>",
             "<p>This LMS course is not connected to an AI-TA course yet.</p>"]
    if org_id:
        label = html.escape(ln.context.get("label") or "")
        parts.append(f"""<h3>Create a new AI-TA course</h3>
<form method="post" action="/v2/lti/setup">
 <input type="hidden" name="ticket" value="{ticket}"><input type="hidden" name="action" value="create">
 <p>Course id <input name="course_id" value="{label}" required> Term <input name="term_id" value="{utcnow().year}" required></p>
 <p>Name <input name="course_name" value="{title}" size="40" required></p>
 <button class="primary">Create course</button>
</form>""")
    if courses:
        opts = "".join(f'<option value="{html.escape(c["course_handle"])}">'
                       f'{html.escape(c.get("course_name") or c["course_handle"])} ({html.escape(c["course_handle"])})</option>'
                       for c in courses)
        parts.append(f"""<h3>Link an existing AI-TA course</h3>
<form method="post" action="/v2/lti/setup">
 <input type="hidden" name="ticket" value="{ticket}"><input type="hidden" name="action" value="link">
 <p><select name="course_handle">{opts}</select> <button>Link</button></p>
</form>""")
    if len(parts) == 2:
        parts.append("<p>You have no AI-TA course to link, and this LMS registration has no organisation for "
                     "new courses. Ask the AI-TA platform operator.</p>")
    return _page("\n".join(parts))


@router.post("/lti/setup", response_class=HTMLResponse)
async def setup(request: Request, store: Store = Depends(get_store)):
    form = await request.form()
    try:
        t = jwt.decode(str(form.get("ticket") or ""), config.signing_secret_key, algorithms=["HS256"],
                       audience=SETUP_AUDIENCE, issuer=TOKEN_ISSUER, options={"require": ["exp"]})
    except jwt.ExpiredSignatureError:
        return _error_page(400, "The setup page expired. Open the activity from your LMS again.")
    except jwt.InvalidTokenError:
        return _error_page(400, "Invalid setup request. Open the activity from your LMS again.")
    reg = await store.get_lti_registration(t["reg_id"])
    if reg is None or reg.get("status", "active") != "active":
        return _error_page(403, "This LMS registration is not active.")
    email, name = t["email"], t.get("name", "")
    request.session["user"] = {"email": email, "name": name, "via": "lti"}
    existing = await store.get_lti_context(t["context_key"])
    if existing and existing.get("course_handle"):      # set up meanwhile (another tab, a colleague)
        return await _after_setup(request, store, existing["course_handle"], reg, t)
    action = form.get("action")
    if action == "create":
        org_id = reg.get("org_id")
        org = await store.get_org(org_id) if org_id else None
        if not org or org.get("status") != "active":
            return _error_page(403, "This LMS registration's organisation is not active in AI-TA.")
        try:
            body = CourseCreate(term_id=str(form.get("term_id") or ""), course_id=str(form.get("course_id") or ""),
                                course_name=str(form.get("course_name") or ""), enrollment_mode="lti")
            course = await new_course(store, org_id, body, email, name, "lti")
        except ValidationError:
            return _error_page(400, "Course id, term and name are required (at most 40, 40 and 200 characters).")
        except HTTPException as e:
            return _error_page(e.status_code, f"{e.detail} Choose another course id or term, or link it instead.")
        ch = course["course_handle"]
    elif action == "link":
        ch = str(form.get("course_handle") or "")
        if ch not in {c["course_handle"] for c in await _linkable(store, email, reg.get("org_id"))}:
            return _error_page(403, "You can only link a course you teach in this LMS's organisation.")
        await store.update_course(ch, {"lti_managed": True})
    else:
        return _error_page(400, "Unknown setup action.")
    ctx = t["context"]
    await store.put_lti_context(t["context_key"], {
        "issuer": t["lti_iss"], "deployment_id": t["deployment_id"], "context_id": ctx.get("id", ""),
        "context_label": ctx.get("label", ""), "context_title": ctx.get("title", ""), "course_handle": ch,
        "reg_id": reg["reg_id"], **(t.get("services") or {}), "created_by": email, "created_at": utcnow()})
    return await _after_setup(request, store, ch, reg, t)


async def _after_setup(request: Request, store: Store, ch: str, reg: dict, t: dict) -> HTMLResponse:
    email, name = t["email"], t.get("name", "")
    if t.get("deep_linking"):
        await apply_role(store, ch, await store.get_course(ch) or {}, email, name, "instructor", t["lti_iss"], t["sub"])
        return await _picker(request, store, ch, reg, t["deployment_id"], t["deep_linking"], email)
    return await _enter_course(store, ch, email, name, "instructor", t["lti_iss"], t["sub"], t.get("custom") or {})


# ---------------------------------------------------------------------------
# Deep Linking: the instructor picks assignments; we return signed content items
# ---------------------------------------------------------------------------

DL_AUDIENCE = "aita-lti-deeplink"


async def _picker(request: Request, store: Store, ch: str, reg: dict, deployment_id: str, dl: dict,
                  email: str) -> HTMLResponse:
    if not dl.get("deep_link_return_url"):
        return _error_page(400, "The LMS did not say where to return the selection (deep_link_return_url).")
    accept = dl.get("accept_types") or ["ltiResourceLink"]
    if "ltiResourceLink" not in accept:
        return _error_page(400, "The LMS asked for content AI-TA does not provide (it offers LTI resource links).")
    if tool_keys.signing_key() is None:
        return _error_page(503, "AI-TA has no LTI tool key configured, so it cannot answer the LMS. "
                                "Ask the AI-TA platform operator.")
    assignments = sorted((a for a in await store.list_assignments(ch) if a.get("status") == "published"),
                         key=lambda a: a.get("assignment_id", ""))
    now = utcnow()
    ticket = html.escape(jwt.encode({
        "aud": DL_AUDIENCE, "iss": TOKEN_ISSUER, "iat": int(now.timestamp()),
        "exp": int((now + dt.timedelta(seconds=cfg().lti.setup_ticket_ttl_s)).timestamp()),
        "email": email, "ch": ch, "reg_id": reg["reg_id"], "deployment_id": deployment_id,
        "return_url": dl["deep_link_return_url"], "data": dl.get("data"),
        "multiple": bool(dl.get("accept_multiple", True)),
    }, config.signing_secret_key, algorithm="HS256"))
    if not assignments:
        rows = "<p>This course has no published assignments yet. Publish one in AI-TA, then add it here.</p>"
    else:
        kind = "checkbox" if dl.get("accept_multiple", True) else "radio"
        rows = "".join(
            f'<p><label><input type="{kind}" name="assignment_id" value="{html.escape(a["assignment_id"])}"> '
            f'{html.escape(a.get("title") or a["assignment_id"])} '
            f'<span class="muted">({ags.max_points(a):g} points)</span></label></p>' for a in assignments)
        rows += '<button class="primary">Add to the LMS course</button>'
    return _page(f"""<h2>Add AI-TA assignments</h2>
<form method="post" action="/v2/lti/deep-link">
 <input type="hidden" name="ticket" value="{ticket}">
 {rows}
 <p><button name="cancel" value="1">Cancel</button></p>
</form>""")


def _autopost(url: str, token: str) -> HTMLResponse:
    return HTMLResponse(f"""<!doctype html><html><body onload="document.forms[0].submit()">
<form method="post" action="{html.escape(url)}"><input type="hidden" name="JWT" value="{html.escape(token)}">
<noscript><button>Continue</button></noscript></form></body></html>""")


@router.post("/lti/deep-link", response_class=HTMLResponse)
async def deep_link(request: Request, store: Store = Depends(get_store)):
    form = await request.form()
    try:
        t = jwt.decode(str(form.get("ticket") or ""), config.signing_secret_key, algorithms=["HS256"],
                       audience=DL_AUDIENCE, issuer=TOKEN_ISSUER, options={"require": ["exp"]})
    except jwt.InvalidTokenError:
        return _error_page(400, "The selection page expired. Choose 'Select content' in the LMS again.")
    reg = await store.get_lti_registration(t["reg_id"])
    if reg is None or reg.get("status", "active") != "active":
        return _error_page(403, "This LMS registration is not active.")
    ch = t["ch"]
    course = await store.get_course(ch)
    if course is None or not (await resolve_course_access(store, t["email"], ch, course)).at_least("instructor"):
        return _error_page(403, "Only the course's instructors can add AI-TA activities.")
    chosen = [str(v) for v in form.getlist("assignment_id")] if not form.get("cancel") else []
    if not t.get("multiple") and len(chosen) > 1:
        return _error_page(400, "The LMS accepts one activity at a time; choose one.")
    base = public_base(request)
    items = []
    for aid in dict.fromkeys(chosen):
        a = await store.get_assignment(ch, aid)
        if a is None or a.get("status") != "published":
            return _error_page(404, f"Assignment {aid!r} is not published in this course.")
        title = a.get("title") or aid
        item = {"type": "ltiResourceLink", "title": title, "url": f"{base}/v2/lti/launch",
                "custom": {"assignment_id": aid}}
        pts = ags.max_points(a)
        if pts > 0:
            item["lineItem"] = {"scoreMaximum": pts, "label": title, "resourceId": aid, "tag": ags.TAG}
        items.append(item)
    key = tool_keys.signing_key()
    if key is None:
        return _error_page(503, "AI-TA has no LTI tool key configured.")
    now = int(utcnow().timestamp())
    claims = {
        "iss": reg["client_id"], "aud": reg["issuer"], "iat": now, "exp": now + 600,
        "nonce": secrets.token_urlsafe(16),
        CLAIM + "message_type": "LtiDeepLinkingResponse", CLAIM + "version": "1.3.0",
        CLAIM + "deployment_id": t["deployment_id"],
        DL_CLAIM + "content_items": items,
    }
    if t.get("data") is not None:
        claims[DL_CLAIM + "data"] = t["data"]
    if not items:
        claims[DL_CLAIM + "msg"] = "No AI-TA assignment was selected."
    token = jwt.encode(claims, key.private_key, algorithm="RS256", headers={"kid": key.kid})
    return _autopost(t["return_url"], token)
