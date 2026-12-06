"""Explicit Gemini context caches for stable prompt prefixes (ARCHITECTURE §15.5).

A tutor prompt is ``system`` (course prompt, rules, question block, course
material) + an optional ``prefix`` (instructor figures for the question) +
the student's history and message. The first two are identical for every
student on a question, so they can live in one Vertex *cached content*
that every turn refers to by name; cached tokens are billed at a fraction
of the input price.

Caches cost storage per token-hour, so one is created only when it pays:

* the prefix is large (``context_cache.min_tokens``, estimated);
* the same prefix was requested ``create_after_requests`` times within
  ``ttl_s`` (counted per instance);
* it lives ``ttl_s`` and is extended while turns keep using it, so an idle
  question's cache expires on its own.

A cache belongs to one model. Caches are keyed by a hash of (model, system,
prefix), so any change to the question, rubric, course material or figures
is a new key, and recorded in a registry (Firestore ``llm_caches/{key}``)
so every Cloud Run instance finds the one cache instead of creating its
own. A failed create (model without caching, prefix too small) is
remembered for ``retry_uncacheable_s``.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from dataclasses import dataclass
from typing import Any, Protocol

from platform_config import get as cfg

IMAGE_TOKENS = 258  # Gemini's charge for one image at default resolution


@dataclass
class CacheHandle:
    name: str
    key: str
    model: str
    tokens: int = 0
    created: bool = False


class Registry(Protocol):
    async def get(self, key: str) -> dict | None: ...
    async def put(self, key: str, doc: dict) -> None: ...


class MemoryRegistry:
    def __init__(self):
        self.docs: dict[str, dict] = {}

    async def get(self, key: str) -> dict | None:
        return self.docs.get(key)

    async def put(self, key: str, doc: dict) -> None:
        self.docs[key] = dict(doc)


class StoreRegistry:
    """Registry in Firestore ``llm_caches/{key}``, through the v2 Store."""

    def __init__(self, store_getter):
        self._store = store_getter

    async def get(self, key: str) -> dict | None:
        return await self._store().get_llm_cache(key)

    async def put(self, key: str, doc: dict) -> None:
        await self._store().put_llm_cache(key, doc)


def _part_json(p: dict) -> dict:
    return {k: v for k, v in p.items() if k != "inline_data"} | (
        {"inline_sha256": hashlib.sha256(p["inline_data"]["data"].encode()).hexdigest()} if "inline_data" in p else {})


def cache_key(model: str, system: str, prefix: list) -> str:
    body = json.dumps({"model": model, "system": system,
                       "prefix": [{"role": m.role, "parts": [_part_json(p) for p in m.parts]} for m in prefix]},
                      sort_keys=True, default=str)
    return hashlib.sha256(body.encode()).hexdigest()


def estimate_tokens(system: str, prefix: list) -> int:
    chars = len(system) + sum(len(p.get("text", "")) for m in prefix for p in m.parts)
    media = sum(1 for m in prefix for p in m.parts if "file_data" in p or "inline_data" in p)
    return chars // 4 + media * IMAGE_TOKENS


def is_cache_error(exc: BaseException) -> bool:
    """The request named a cache that no longer exists (expired or deleted)."""
    msg = str(exc).lower().replace(" ", "")
    return "cachedcontent" in msg or "cached_content" in msg


class ContextCaches:
    def __init__(self, registry: Registry, client_getter, clock=time.time):
        self._registry = registry
        self._client = client_getter
        self._clock = clock
        self._mem: dict[str, dict] = {}
        self._seen: dict[str, list[float]] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self.stats = {"hits": 0, "created": 0, "skipped_small": 0, "waiting": 0, "failed": 0, "extended": 0}

    async def lookup(self, model: str, system: str, prefix: list, label: str = "") -> CacheHandle | None:
        """A live cache for this exact prefix on *model*, creating one when it pays."""
        c = cfg().context_cache
        if not c.enabled:
            return None
        if estimate_tokens(system, prefix) < c.min_tokens:
            self.stats["skipped_small"] += 1
            return None
        key = cache_key(model, system, prefix)
        now = self._clock()
        doc = self._mem.get(key) or await self._registry.get(key)
        if doc and doc.get("name") and doc.get("expire_at", 0) > now + 60:
            self._mem[key] = doc
            if doc["expire_at"] - now < c.ttl_s / 2:
                await self._extend(key, doc)
            self.stats["hits"] += 1
            return CacheHandle(doc["name"], key, model, int(doc.get("tokens") or 0))
        if doc and doc.get("uncacheable_until", 0) > now:
            return None
        seen = [t for t in self._seen.get(key, []) if now - t < c.ttl_s] + [now]
        self._seen[key] = seen
        if len(seen) < c.create_after_requests:
            self.stats["waiting"] += 1
            return None
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            doc = self._mem.get(key)
            if doc and doc.get("name") and doc.get("expire_at", 0) > now + 60:
                return CacheHandle(doc["name"], key, model, int(doc.get("tokens") or 0))
            return await self._create(key, model, system, prefix, label, now)

    async def _create(self, key, model, system, prefix, label, now) -> CacheHandle | None:
        from google.genai import types

        from v2.llm import _to_genai
        c = cfg().context_cache
        try:
            cc = await self._client().aio.caches.create(model=model, config=types.CreateCachedContentConfig(
                system_instruction=system or None, contents=_to_genai(prefix) or None,
                ttl=f"{c.ttl_s}s", display_name=(label or key[:16])[:120]))
        except Exception as e:  # noqa: BLE001  (unsupported model, too small, quota...)
            self.stats["failed"] += 1
            logging.warning("Context cache not created for %s (%s): %s", label, model, e)
            doc = {"name": None, "model": model, "uncacheable_until": now + c.retry_uncacheable_s,
                   "error": f"{type(e).__name__}: {e}"[:300], "label": label}
            self._mem[key] = doc
            await self._registry.put(key, doc)
            return None
        meta = getattr(cc, "usage_metadata", None)
        tokens = int(getattr(meta, "total_token_count", 0) or 0)
        doc = {"name": cc.name, "model": model, "expire_at": now + c.ttl_s, "tokens": tokens,
               "label": label, "created_at": now}
        self._mem[key] = doc
        await self._registry.put(key, doc)
        self.stats["created"] += 1
        logging.info("Context cache created %s for %s (%s, %d tokens)", cc.name, label, model, tokens)
        return CacheHandle(cc.name, key, model, tokens, created=True)

    async def _extend(self, key: str, doc: dict) -> None:
        from google.genai import types
        c = cfg().context_cache
        try:
            await self._client().aio.caches.update(
                name=doc["name"], config=types.UpdateCachedContentConfig(ttl=f"{c.ttl_s}s"))
        except Exception as e:  # noqa: BLE001  (best effort; it may just expire)
            logging.warning("Context cache %s not extended: %s", doc["name"], e)
            return
        doc["expire_at"] = self._clock() + c.ttl_s
        self.stats["extended"] += 1
        await self._registry.put(key, doc)

    async def invalidate(self, handle: CacheHandle) -> None:
        self._mem.pop(handle.key, None)
        self._seen.pop(handle.key, None)
        await self._registry.put(handle.key, {"name": None, "model": handle.model, "invalidated_at": self._clock()})


def summary(stats: dict[str, Any]) -> str:
    return ", ".join(f"{k}={v}" for k, v in stats.items())
