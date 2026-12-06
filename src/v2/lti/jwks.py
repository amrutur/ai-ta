"""Platform (LMS) signing keys, fetched from each registration's JWKS URL.

Kept ``lti.jwks_cache_s``; a token signed with a ``kid`` we have not seen
refetches immediately (the platform rotated its key), but such refetches
happen at most once per ``lti.jwks_refresh_min_s`` per URL so forged kids
cannot make us hammer the LMS.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable

import jwt

from platform_config import get as cfg

Fetch = Callable[[str], Awaitable[dict]]


class JwksError(Exception):
    pass


async def http_fetch(url: str) -> dict:
    import httpx
    async with httpx.AsyncClient(timeout=10, follow_redirects=True) as c:
        r = await c.get(url, headers={"Accept": "application/json"})
        r.raise_for_status()
        return r.json()


class PlatformJwks:
    def __init__(self, fetch: Fetch = http_fetch, clock=time.time):
        self._fetch = fetch
        self._clock = clock
        self._sets: dict[str, tuple[dict[str, jwt.PyJWK], float]] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._miss_at: dict[str, float] = {}
        self.fetches = 0

    async def _load(self, url: str) -> dict[str, jwt.PyJWK]:
        self.fetches += 1
        try:
            data = await self._fetch(url)
            keyset = jwt.PyJWKSet.from_dict(data)
        except Exception as e:  # noqa: BLE001  (network, JSON, no usable keys)
            raise JwksError(f"Could not load the platform keys from {url}: {type(e).__name__}") from e
        keys = {k.key_id or "": k for k in keyset.keys}
        self._sets[url] = (keys, self._clock())
        return keys

    async def key(self, url: str, kid: str | None) -> jwt.PyJWK:
        now = self._clock()
        c = cfg().lti
        entry = self._sets.get(url)
        stale = entry is None or now - entry[1] > c.jwks_cache_s
        miss = not stale and not _pick(entry[0], kid) and now - self._miss_at.get(url, -1e18) >= c.jwks_refresh_min_s
        if stale or miss:
            if miss:
                self._miss_at[url] = now
            async with self._locks.setdefault(url, asyncio.Lock()):
                fresh = self._sets.get(url)
                if fresh is entry:          # nobody refreshed while we waited
                    await self._load(url)
            entry = self._sets[url]
        key = _pick(entry[0], kid)
        if key is None:
            raise JwksError(f"The platform's key {kid!r} is not in its JWKS.")
        return key


def _pick(keys: dict[str, jwt.PyJWK], kid: str | None) -> jwt.PyJWK | None:
    if kid:
        return keys.get(kid)
    return next(iter(keys.values())) if len(keys) == 1 else None


_default: PlatformJwks | None = None


def get_platform_jwks() -> PlatformJwks:
    """FastAPI dependency (one cache per process; overridden in tests)."""
    global _default
    if _default is None:
        _default = PlatformJwks()
    return _default
