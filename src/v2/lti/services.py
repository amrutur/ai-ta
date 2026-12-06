"""Calls from the tool to the LMS (LTI Advantage, ARCHITECTURE §7).

AGS and NRPS need an OAuth2 access token from the platform's token
endpoint, obtained with the ``client_credentials`` grant and a JWT bearer
client assertion signed with the tool key (IMS Security Framework §4.1).
Tokens are cached per (registration, scopes) until shortly before expiry.
"""

from __future__ import annotations

import re
import secrets
import time

import httpx
import jwt

from platform_config import get as cfg
from v2.lti import keys as tool_keys

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
SCOPE_LINEITEM = "https://purl.imsglobal.org/spec/lti-ags/scope/lineitem"
SCOPE_LINEITEM_RO = "https://purl.imsglobal.org/spec/lti-ags/scope/lineitem.readonly"
SCOPE_SCORE = "https://purl.imsglobal.org/spec/lti-ags/scope/score"
SCOPE_NRPS = "https://purl.imsglobal.org/spec/lti-nrps/scope/contextmembership.readonly"


class ServiceError(Exception):
    pass


def _short(r: httpx.Response) -> str:
    return f"{r.status_code} {r.text[:200]}".strip()


class PlatformServices:
    def __init__(self, transport: httpx.AsyncBaseTransport | None = None, clock=time.time):
        self._transport = transport
        self._clock = clock
        self._tokens: dict[tuple[str, tuple[str, ...]], tuple[str, float]] = {}
        self.token_requests = 0

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self._transport, timeout=cfg().lti.http_timeout_s,
                                 follow_redirects=False)

    def client_assertion(self, reg: dict) -> str:
        key = tool_keys.signing_key()
        if key is None:
            raise ServiceError("No LTI tool key is configured, so AI-TA cannot call the LMS.")
        now = int(self._clock())
        return jwt.encode({
            "iss": reg["client_id"], "sub": reg["client_id"],
            "aud": reg.get("auth_audience") or reg["auth_token_url"],
            "iat": now, "exp": now + 300, "jti": secrets.token_urlsafe(16),
        }, key.private_key, algorithm="RS256", headers={"kid": key.kid})

    async def token(self, reg: dict, scopes: list[str]) -> str:
        ck = (reg["reg_id"], tuple(sorted(scopes)))
        cached = self._tokens.get(ck)
        if cached and cached[1] > self._clock():
            return cached[0]
        self.token_requests += 1
        async with self._client() as c:
            r = await c.post(reg["auth_token_url"], data={
                "grant_type": "client_credentials", "client_assertion_type": ASSERTION_TYPE,
                "client_assertion": self.client_assertion(reg), "scope": " ".join(sorted(scopes))},
                headers={"Accept": "application/json"})
        if r.status_code != 200:
            raise ServiceError(f"The LMS refused a service token: {_short(r)}")
        body = r.json()
        tok = body.get("access_token")
        if not tok:
            raise ServiceError("The LMS token response has no access_token.")
        ttl = int(body.get("expires_in") or 3600)
        self._tokens[ck] = (tok, self._clock() + max(30, ttl - 60))
        return tok

    async def request(self, reg: dict, scopes: list[str], method: str, url: str, *,
                      accept: str = "application/json", json_body: dict | None = None,
                      content_type: str | None = None) -> httpx.Response:
        """One authorised call. A 401 drops the cached token and retries once."""
        for attempt in (0, 1):
            tok = await self.token(reg, scopes)
            headers = {"Authorization": f"Bearer {tok}", "Accept": accept}
            if content_type:
                headers["Content-Type"] = content_type
            async with self._client() as c:
                r = await c.request(method, url, headers=headers,
                                    content=None if json_body is None else _dumps(json_body))
            if r.status_code == 401 and attempt == 0:
                self._tokens.pop((reg["reg_id"], tuple(sorted(scopes))), None)
                continue
            return r
        return r  # pragma: no cover


def _dumps(body: dict) -> bytes:
    import json
    return json.dumps(body).encode()


_LINK = re.compile(r'<([^>]+)>\s*;\s*rel="?([^";]+)"?')


def next_link(r: httpx.Response) -> str | None:
    for url, rel in _LINK.findall(r.headers.get("link", "")):
        if "next" in rel.split():
            return url
    return None


_default: PlatformServices | None = None


def get_platform_services() -> PlatformServices:
    """FastAPI dependency (one token cache per process; overridden in tests)."""
    global _default
    if _default is None:
        _default = PlatformServices()
    return _default
