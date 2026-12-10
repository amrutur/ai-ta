"""Sign-in for notebook clients (ARCHITECTURE §5.3).

Two ways to get an access token:

* the **device flow**: :func:`start_device_flow` returns a link and a code to
  show the user; :meth:`DeviceFlow.poll` waits until they approve it;
* a **connect key** shown by an LMS launch: :func:`redeem_connect_key`.

Tokens are cached per server in ``~/.config/aita/credentials.json`` (mode
0600), so a notebook restart does not ask again while the token is valid.
``AITA_TOKEN`` in the environment overrides the cache.
"""

from __future__ import annotations

import json
import os
import pathlib
import time
from dataclasses import dataclass

import httpx

from aita import version
from aita.errors import AitaError

CACHE_ENV = "AITA_CREDENTIALS"
REFRESH_MARGIN_S = 300  # treat a token this close to expiry as expired


def cache_path() -> pathlib.Path:
    if os.environ.get(CACHE_ENV):
        return pathlib.Path(os.environ[CACHE_ENV])
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return pathlib.Path(base) / "aita" / "credentials.json"


def _key(server: str) -> str:
    return server.rstrip("/")


@dataclass
class Token:
    access_token: str
    expires_at: float
    email: str = ""
    name: str = ""

    @property
    def valid(self) -> bool:
        return time.time() < self.expires_at - REFRESH_MARGIN_S


def _read_cache() -> dict:
    try:
        return json.loads(cache_path().read_text())
    except (OSError, ValueError):
        return {}


def cached_servers() -> list[str]:
    """Servers with a cached token that is still valid, most recently signed in first."""
    out = []
    for server, d in _read_cache().items():
        try:
            if Token(**{k: d[k] for k in ("access_token", "expires_at") if k in d}).valid:
                out.append((float(d.get("expires_at") or 0), server))
        except (TypeError, KeyError, ValueError):
            continue
    return [s for _, s in sorted(out, reverse=True)]


def load_token(server: str) -> Token | None:
    """A valid cached token for *server*, or ``AITA_TOKEN``; else None."""
    env = os.environ.get("AITA_TOKEN")
    if env:
        return Token(env, float("inf"))
    rec = _read_cache().get(_key(server))
    if not rec:
        return None
    tok = Token(rec["access_token"], float(rec["expires_at"]), rec.get("email", ""), rec.get("name", ""))
    return tok if tok.valid else None


def save_token(server: str, tok: Token) -> None:
    path = cache_path()
    data = _read_cache()
    data[_key(server)] = {"access_token": tok.access_token, "expires_at": tok.expires_at,
                          "email": tok.email, "name": tok.name}
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data))
        os.chmod(tmp, 0o600)
        tmp.replace(path)
    except OSError:
        pass  # a read-only home only costs a sign-in per session


def forget_token(server: str) -> None:
    data = _read_cache()
    if data.pop(_key(server), None) is not None:
        try:
            cache_path().write_text(json.dumps(data))
        except OSError:
            pass


def _token_from(body: dict) -> Token:
    return Token(body["access_token"], time.time() + float(body.get("expires_in", 3600)),
                 body.get("email", ""), body.get("name", ""))


def _too_old(r: httpx.Response) -> httpx.Response:
    """Raise the server's upgrade message when this client is too old (426)."""
    if r.status_code == 426:
        from aita.api import _detail

        msg, body = _detail(r)
        raise AitaError(426, msg, body)
    return r


def _post_token(http: httpx.Client, server: str, device_code: str) -> httpx.Response:
    return _too_old(http.post(f"{_key(server)}/v2/auth/token", data={"device_code": device_code},
                              headers=version.headers()))


def redeem_connect_key(server: str, key: str, http: httpx.Client | None = None) -> Token:
    """Exchange a one-time connect key (from the console or an LMS launch) for a token."""
    http = http or httpx.Client(timeout=30)
    r = _post_token(http, server, key.strip())
    body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    if r.status_code != 200 or "access_token" not in body:
        raise AitaError(r.status_code, body.get("error_description") or "The connect key was not accepted. "
                        "Get a new key from the assignment page in the AI-TA console, "
                        "or open the activity in your LMS again.")
    tok = _token_from(body)
    save_token(server, tok)
    return tok


@dataclass
class DeviceFlow:
    """A started device sign-in: show ``verification_uri_complete`` (or the
    ``verification_uri`` and ``user_code``), then call :meth:`poll`."""

    server: str
    device_code: str
    user_code: str
    verification_uri: str
    verification_uri_complete: str
    interval: float
    expires_at: float
    http: httpx.Client

    def poll_once(self) -> Token | None:
        """One poll: a token, None while pending; raises when it failed."""
        r = _post_token(self.http, self.server, self.device_code)
        body = r.json()
        if r.status_code == 200 and "access_token" in body:
            tok = _token_from(body)
            save_token(self.server, tok)
            return tok
        err = body.get("error")
        if err == "authorization_pending":
            return None
        if err == "slow_down":
            self.interval += 5
            return None
        raise AitaError(r.status_code, body.get("error_description") or err or "Sign-in failed.")

    def poll(self, sleep=time.sleep, cancelled=lambda: False) -> Token:
        """Poll until approved, denied or expired."""
        while time.time() < self.expires_at:
            if cancelled():
                raise AitaError(0, "Sign-in cancelled.")
            tok = self.poll_once()
            if tok is not None:
                return tok
            sleep(self.interval)
        raise AitaError(400, "The sign-in code expired. Start again.")


def start_device_flow(server: str, client: str = "aita-client", http: httpx.Client | None = None) -> DeviceFlow:
    http = http or httpx.Client(timeout=30)
    r = _too_old(http.post(f"{_key(server)}/v2/auth/device", json={"client": client},
                           headers=version.headers()))
    if r.status_code != 200:
        raise AitaError(r.status_code, "Could not start sign-in.")
    d = r.json()
    return DeviceFlow(server=server, device_code=d["device_code"], user_code=d["user_code"],
                      verification_uri=d["verification_uri"],
                      verification_uri_complete=d.get("verification_uri_complete") or d["verification_uri"],
                      interval=float(d.get("interval", 5)), expires_at=time.time() + float(d.get("expires_in", 600)),
                      http=http)
