"""The web console at ``/console`` (IMPLEMENTATION_PLAN phase 8, ROLES.md).

One page shell for every console path; the pages are plain JS modules in
``console_static/`` that call the ``/v2`` JSON API with the session cookie.
All rules live in the API, so this module only serves files and handles
sign-in and sign-out. Writes from the pages carry ``X-AITA-Console: 1``,
which ``authz.check_session_write`` requires for cookie-authenticated writes.
"""

from __future__ import annotations

import hashlib
import html
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

STATIC_DIR = Path(__file__).with_name("console_static")
_TYPES = {".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
          ".svg": "image/svg+xml"}

# Same-origin scripts and styles only; the API is same-origin too.
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; "
       "object-src 'none'")
_HEADERS = {"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "same-origin"}

router = APIRouter(tags=["v2 console"], include_in_schema=False)


def _asset_version() -> str:
    """Changes whenever any asset changes, so browsers fetch the new files."""
    h = hashlib.sha256()
    for p in sorted(STATIC_DIR.iterdir()):
        if p.suffix in _TYPES:
            h.update(p.name.encode())
            h.update(p.read_bytes())
    return h.hexdigest()[:12]


VERSION = _asset_version()

_SHELL = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI-TA</title>
<link rel="icon" href="data:,">
<link rel="stylesheet" href="/console/static/app.css?v={v}">
<script type="module" src="/console/static/app.js?v={v}"></script>
</head>
<body>
<header class="top">
  <a class="brand" href="/console" data-link>AI-TA</a>
  <nav id="crumbs" aria-label="Breadcrumb"></nav>
  <div class="who"><span id="who"></span> <a href="/console/signout">Sign out</a></div>
</header>
<main id="main" tabindex="-1"><p class="muted">Loading…</p></main>
<noscript><p class="error">The AI-TA console needs JavaScript.</p></noscript>
</body>
</html>"""


def _signed_in(request: Request) -> bool:
    user = request.session.get("user") if "session" in request.scope else None
    return bool(user and user.get("email"))


@router.get("/console/static/{name}")
async def static_file(name: str, request: Request):
    path = STATIC_DIR / name
    # Only plain file names of known types inside the folder.
    if "/" in name or "\\" in name or name.startswith(".") or path.suffix not in _TYPES \
            or not path.is_file():
        raise HTTPException(404, "Not found.")
    body = path.read_bytes()
    etag = '"' + hashlib.sha256(body).hexdigest()[:16] + '"'
    # Modules import each other by plain URL, so revalidate instead of caching blindly.
    headers = {"Cache-Control": "no-cache", "ETag": etag, "X-Content-Type-Options": "nosniff"}
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers=headers)
    return Response(body, media_type=_TYPES[path.suffix], headers=headers)


@router.get("/console/signout", response_class=HTMLResponse)
async def signout(request: Request):
    request.session.clear()
    return HTMLResponse(
        '<!doctype html><meta charset="utf-8"><meta name="viewport" '
        'content="width=device-width, initial-scale=1"><title>Signed out</title>'
        '<link rel="icon" href="data:,">'
        f'<link rel="stylesheet" href="/console/static/app.css?v={VERSION}">'
        '<main class="narrow"><h1>Signed out</h1><p>You have signed out of AI-TA.</p>'
        '<p><a class="button primary" href="/console">Sign in again</a></p></main>',
        headers={**_HEADERS, "Cache-Control": "no-store"})


@router.get("/console", response_class=HTMLResponse)
@router.get("/console/{rest:path}", response_class=HTMLResponse)
async def shell(request: Request, rest: str = ""):
    path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    if not _signed_in(request):
        return RedirectResponse(f"/login?next={quote(path, safe='')}", status_code=302)
    return HTMLResponse(_SHELL.format(v=html.escape(VERSION)),
                        headers={**_HEADERS, "Cache-Control": "no-store"})
