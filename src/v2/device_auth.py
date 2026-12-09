"""Device authorization flow for notebook clients (ARCHITECTURE §5.3).

Modelled on OAuth 2.0 Device Authorization Grant (RFC 8628):

1. ``POST /v2/auth/device``: the client gets ``device_code`` (secret, kept by
   the client), ``user_code`` (short, shown to the user) and a verification URL.
2. The user opens ``/v2/auth/activate?user_code=…``, signs in with Google
   (existing /login, which returns here via ``?next=``) and approves.
3. The client polls ``POST /v2/auth/token`` until it receives an access token.

Only a SHA-256 hash of the device code is stored. Approval requires a
signed-in browser session *and* a CSRF-protected POST, so a link alone cannot
approve a code. Tokens are single-use: a second redemption fails.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import os
import secrets
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from platform_config import get as cfg
from v2.authz import get_store, issue_access_token
from v2.store import Store, norm_email, utcnow

router = APIRouter(prefix="/auth", tags=["v2 auth"])

USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ"  # no vowels (no words), no 0/O/1/I confusion
USER_CODE_LEN = 8
# Timings come from config/platform-config.yaml (auth.*).


def device_code_ttl() -> dt.timedelta:
    return dt.timedelta(seconds=cfg().auth.device_code_ttl_s)


def poll_interval() -> int:
    return cfg().auth.device_poll_interval_s


def _hash(device_code: str) -> str:
    return hashlib.sha256(device_code.encode()).hexdigest()


def normalize_user_code(raw: str | None) -> str:
    chars = [c for c in (raw or "").upper() if c in USER_CODE_ALPHABET]
    if len(chars) != USER_CODE_LEN:
        return ""
    s = "".join(chars)
    return f"{s[:4]}-{s[4:]}"


def _new_user_code() -> str:
    s = "".join(secrets.choice(USER_CODE_ALPHABET) for _ in range(USER_CODE_LEN))
    return f"{s[:4]}-{s[4:]}"


async def issue_connect_key(store: Store, email: str, name: str, client: str) -> str:
    """A *connect key*: an already-approved device code for a person who is
    signed in elsewhere (an LMS launch, the console). A notebook client redeems
    it once at ``POST /v2/auth/token``, within the device-code lifetime."""
    code = secrets.token_urlsafe(32)
    now = utcnow()
    for _ in range(5):
        user_code = _new_user_code()
        if not await store.user_code_exists(user_code):
            break
    await store.create_device_code(_hash(code), user_code, {
        "status": "approved", "client": client, "email": email, "name": name, "created_at": now,
        "approved_at": now, "expires_at": now + device_code_ttl(),
        "interval": poll_interval(), "last_poll": None})
    return code


def _oauth_error(error: str, description: str, status: int = 400, **extra) -> JSONResponse:
    return JSONResponse({"error": error, "error_description": description, **extra}, status_code=status)


def _as_aware(t: dt.datetime) -> dt.datetime:
    return t if t.tzinfo else t.replace(tzinfo=dt.UTC)


def public_base(request: Request) -> str:
    """The server's public origin: ``AITA_PUBLIC_URL``, else the request's (with
    the scheme the proxy saw, since Cloud Run terminates TLS)."""
    env = os.environ.get("AITA_PUBLIC_URL", "").rstrip("/")
    if env:
        return env
    base = str(request.base_url).rstrip("/")
    if request.headers.get("x-forwarded-proto") == "https" and base.startswith("http://"):
        base = "https://" + base[7:]
    return base


# ---------------------------------------------------------------------------
# 1. Device authorization request
# ---------------------------------------------------------------------------

@router.post("/device")
async def device_authorization(request: Request, store: Store = Depends(get_store)):
    try:
        body = await request.json()
    except Exception:
        body = {}
    client = str((body or {}).get("client", ""))[:100]

    device_code = secrets.token_urlsafe(32)
    for _ in range(5):
        user_code = _new_user_code()
        if not await store.user_code_exists(user_code):
            break
    else:  # pragma: no cover - 20^8 code space makes this practically unreachable
        raise HTTPException(503, "Could not allocate a sign-in code; please retry.")

    now = utcnow()
    await store.create_device_code(_hash(device_code), user_code, {
        "status": "pending", "client": client, "created_at": now,
        "expires_at": now + device_code_ttl(), "interval": poll_interval(), "last_poll": None,
    })
    verify = f"{public_base(request)}/v2/auth/activate"
    return {
        "device_code": device_code,
        "user_code": user_code,
        "verification_uri": verify,
        "verification_uri_complete": f"{verify}?user_code={quote(user_code)}",
        "expires_in": int(device_code_ttl().total_seconds()),
        "interval": poll_interval(),
    }


# ---------------------------------------------------------------------------
# 3. Token polling
# ---------------------------------------------------------------------------

@router.post("/token")
async def device_token(request: Request, store: Store = Depends(get_store)):
    ctype = request.headers.get("content-type", "")
    if ctype.startswith("application/json"):
        body = await request.json()
    else:
        body = dict(await request.form())
    device_code = str(body.get("device_code") or "")
    if not device_code:
        return _oauth_error("invalid_request", "device_code is required.")

    h = _hash(device_code)
    rec = await store.get_device_code(h)
    if rec is None or rec.get("status") == "consumed":
        return _oauth_error("invalid_grant", "Unknown or already used device code.")
    now = utcnow()
    if now > _as_aware(rec["expires_at"]):
        return _oauth_error("expired_token", "The sign-in code expired. Start again.")
    if rec.get("status") == "denied":
        return _oauth_error("access_denied", "Sign-in was denied.")

    interval = int(rec.get("interval") or poll_interval())
    last = rec.get("last_poll")
    if last is not None and (now - _as_aware(last)).total_seconds() < interval:
        interval += cfg().auth.device_slow_down_step_s
        await store.update_device_code(h, {"interval": interval, "last_poll": now})
        return _oauth_error("slow_down", "Polling too fast.", interval=interval)

    if rec.get("status") != "approved":
        await store.update_device_code(h, {"last_poll": now})
        return _oauth_error("authorization_pending", "Waiting for the user to approve.")

    await store.update_device_code(h, {"status": "consumed", "consumed_at": now, "last_poll": now})
    email, name = rec["email"], rec.get("name", "")
    await store.touch_user(email, name)
    token, expires_in = issue_access_token(email, name, now=now)
    return {"access_token": token, "token_type": "Bearer", "expires_in": expires_in,
            "email": email, "name": name}


# ---------------------------------------------------------------------------
# 2. Activation page (browser)
# ---------------------------------------------------------------------------

_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI-TA sign-in</title>
<style>
 body{{font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;color:#1f2328}}
 .code{{font:600 1.8rem ui-monospace,monospace;letter-spacing:.15em;padding:.5rem 1rem;border:1px solid #d0d7de;border-radius:8px;display:inline-block}}
 button{{font-size:1rem;padding:.55rem 1.2rem;border-radius:6px;border:1px solid #d0d7de;cursor:pointer;margin-right:.5rem}}
 .primary{{background:#1f6feb;color:#fff;border-color:#1f6feb}} .muted{{color:#59636e}}
 input{{font:1.2rem ui-monospace,monospace;padding:.4rem;text-transform:uppercase}}
</style></head><body>{body}</body></html>"""


def _page(body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(_PAGE.format(body=body), status_code=status)


@router.get("/activate", response_class=HTMLResponse)
async def activate_page(request: Request, user_code: str | None = None, store: Store = Depends(get_store)):
    code = normalize_user_code(user_code)
    user = request.session.get("user")
    if not user or not user.get("email"):
        nxt = "/v2/auth/activate" + (f"?user_code={quote(code)}" if code else "")
        return RedirectResponse(f"/login?next={quote(nxt, safe='')}", status_code=302)

    if not code:
        return _page(f"""<h2>Connect a notebook to AI-TA</h2>
<form method="get"><p>Enter the code shown in your notebook:</p>
<input name="user_code" placeholder="XXXX-XXXX" autofocus> <button class="primary">Continue</button></form>
<p class="muted">Signed in as {html.escape(user['email'])}</p>""")

    h = await store.device_hash_for_user_code(code)
    rec = await store.get_device_code(h) if h else None
    if not rec or rec.get("status") != "pending" or utcnow() > _as_aware(rec["expires_at"]):
        return _page("""<h2>Code not valid</h2><p>This code is unknown, expired or already used.
Run the sign-in step in your notebook again to get a new code.</p>""", status=400)

    csrf = secrets.token_urlsafe(16)
    request.session["v2_device_csrf"] = csrf
    client = html.escape(rec.get("client") or "a notebook")
    return _page(f"""<h2>Connect {client} to AI-TA?</h2>
<p>Check that this code matches the one in your notebook:</p><p class="code">{html.escape(code)}</p>
<p>The notebook will be able to use AI-TA as <b>{html.escape(user['email'])}</b> for 12 hours.</p>
<form method="post">
 <input type="hidden" name="user_code" value="{html.escape(code)}">
 <input type="hidden" name="csrf" value="{csrf}">
 <button class="primary" name="decision" value="approve">Approve</button>
 <button name="decision" value="deny">Deny</button>
</form>
<p class="muted">If you did not start this sign-in, choose Deny.</p>""")


@router.post("/activate", response_class=HTMLResponse)
async def activate_submit(request: Request, user_code: str = Form(...), decision: str = Form(...),
                          csrf: str = Form(...), store: Store = Depends(get_store)):
    user = request.session.get("user")
    if not user or not user.get("email"):
        raise HTTPException(401, "Not signed in.")
    expected = request.session.pop("v2_device_csrf", None)
    if not expected or not secrets.compare_digest(expected, csrf):
        return _page("<h2>Session expired</h2><p>Reload the sign-in page and try again.</p>", status=400)
    code = normalize_user_code(user_code)
    h = await store.device_hash_for_user_code(code) if code else None
    rec = await store.get_device_code(h) if h else None
    if not rec or rec.get("status") != "pending" or utcnow() > _as_aware(rec["expires_at"]):
        return _page("<h2>Code not valid</h2><p>This code is unknown, expired or already used.</p>", status=400)

    if decision == "approve":
        await store.update_device_code(h, {"status": "approved", "email": norm_email(user["email"]),
                                           "name": user.get("name", ""), "approved_at": utcnow()})
        return _page("<h2>Connected ✓</h2><p>You can close this tab and return to your notebook.</p>")
    await store.update_device_code(h, {"status": "denied", "denied_at": utcnow()})
    return _page("<h2>Sign-in denied</h2><p>The notebook was not connected.</p>")
