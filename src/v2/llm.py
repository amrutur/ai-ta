"""The v2 seam to the language model and to course-material retrieval.

v2 talks to the model directly through ``model_registry`` rather than
through ADK runners: conversation history lives in v2's own thread store
(ARCHITECTURE §9.1), streaming yields real token deltas, and every call
returns its token usage for the ledger (§10).

Route handlers depend on :func:`get_llm` and :func:`get_retriever`, which
tests override with fakes, so prompt assembly and data flow are tested
without Vertex AI.

Messages are plain data: ``Message(role, parts)`` with parts
``{"text": str}``, ``{"inline_data": {"mime_type": str, "data": base64}}`` or
``{"file_data": {"mime_type": str, "file_uri": "gs://..."}}`` (blob-store media,
read by Vertex directly, so the bytes never pass through the API server).
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import asdict, dataclass, field
from typing import Any, Protocol

import model_registry
from platform_config import get as cfg
from v2 import llm_cache


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cached_tokens: int = 0
    thoughts_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens + self.thoughts_tokens

    def to_dict(self) -> dict[str, int]:
        return {**asdict(self), "total_tokens": self.total_tokens}

    @classmethod
    def from_genai(cls, meta: Any) -> Usage:
        def n(attr: str) -> int:
            v = getattr(meta, attr, None)
            return int(v) if isinstance(v, (int, float)) else 0
        return cls(n("prompt_token_count"), n("candidates_token_count"),
                   n("cached_content_token_count"), n("thoughts_token_count"))


@dataclass
class Message:
    role: str  # "user" | "model"
    parts: list[dict] = field(default_factory=list)

    @classmethod
    def text(cls, role: str, text: str) -> Message:
        return cls(role, [{"text": text}])

    def plain_text(self) -> str:
        return "".join(p.get("text", "") for p in self.parts)


@dataclass
class StreamEvent:
    text: str = ""
    model: str | None = None
    usage: Usage | None = None
    cache: dict | None = None  # on the first event when an explicit cache served the prefix


@dataclass
class Completion:
    text: str
    model: str
    usage: Usage


class LLM(Protocol):
    def stream(self, role: str, system: str, messages: list[Message],
               preferred: str | None = None, prefix: list[Message] | None = None,
               cache_label: str | None = None) -> AsyncIterator[StreamEvent]:
        """*system* + *prefix* are the stable part of the prompt; with a
        *cache_label* they may be served from an explicit context cache."""

    async def generate(self, role: str, system: str, messages: list[Message],
                       preferred: str | None = None, json_schema: dict | None = None) -> Completion: ...


# ---------------------------------------------------------------------------
# Vertex AI (google-genai) implementation
# ---------------------------------------------------------------------------

_RESOLUTION = {"low": "MEDIA_RESOLUTION_LOW", "medium": "MEDIA_RESOLUTION_MEDIUM", "high": "MEDIA_RESOLUTION_HIGH"}


def _file_part(types, p: dict):
    """A blob-store file part, with optional ``video_metadata`` ({fps,
    start_offset, end_offset}) and ``media_resolution`` (low/medium/high)."""
    d = p["file_data"]
    kw: dict = {"file_data": types.FileData(file_uri=d["file_uri"], mime_type=d["mime_type"])}
    if p.get("video_metadata"):
        kw["video_metadata"] = types.VideoMetadata(**p["video_metadata"])
    if p.get("media_resolution") in _RESOLUTION:
        kw["media_resolution"] = types.PartMediaResolution(level=_RESOLUTION[p["media_resolution"]])
    return types.Part(**kw)


def _to_genai(messages: list[Message]):
    from google.genai import types
    out = []
    for m in messages:
        parts = []
        for p in m.parts:
            if "text" in p:
                parts.append(types.Part.from_text(text=p["text"]))
            elif "inline_data" in p:
                d = p["inline_data"]
                parts.append(types.Part.from_bytes(data=base64.b64decode(d["data"]), mime_type=d["mime_type"]))
            elif "file_data" in p:
                parts.append(_file_part(types, p))
        out.append(types.Content(role=m.role, parts=parts))
    return out


def _chunk_text(chunk: Any) -> str:
    """Visible text of a response chunk (thought parts excluded)."""
    text = ""
    for cand in (getattr(chunk, "candidates", None) or [])[:1]:
        content = getattr(cand, "content", None)
        for part in (getattr(content, "parts", None) or []):
            if getattr(part, "thought", False) is True:
                continue
            text += getattr(part, "text", None) or ""
    return text


class GenaiLLM:
    """Real model access with registry fallback, explicit context caches for
    stable prefixes, and a process-wide concurrency cap."""

    def __init__(self, concurrency: int | None = None, caches=None):
        self._sem = asyncio.Semaphore(concurrency or cfg().models.v2_concurrency)
        self.caches = caches

    async def stream(self, role: str, system: str, messages: list[Message],
                     preferred: str | None = None, prefix: list[Message] | None = None,
                     cache_label: str | None = None) -> AsyncIterator[StreamEvent]:
        prefix = prefix or []
        used: dict[str, Any] = {}

        async def request_for(model: str, use_cache: bool):
            handle = None
            if use_cache and cache_label is not None and self.caches is not None:
                handle = await self.caches.lookup(model, system, prefix, cache_label)
            if handle is not None:
                used["handle"] = handle
                return _to_genai(messages), {"cached_content": handle.name}
            used.pop("handle", None)
            return _to_genai(prefix + messages), ({"system_instruction": system} if system else None)

        async with self._sem:
            for use_cache in (True, False):
                started = False
                try:
                    async for chunk, model in model_registry.generate_content_stream(
                            role, None, preferred=preferred,
                            request_for=lambda m, u=use_cache: request_for(m, u)):
                        meta = getattr(chunk, "usage_metadata", None)
                        ev = StreamEvent(_chunk_text(chunk), model, Usage.from_genai(meta) if meta else None)
                        if not started and used.get("handle") is not None:
                            h = used["handle"]
                            ev.cache = {"name": h.name, "created": h.created, "tokens": h.tokens, "model": h.model}
                        started = True
                        yield ev
                    return
                except Exception as e:
                    # The cache expired or was deleted under us: drop it, resend in full.
                    if started or "handle" not in used or not llm_cache.is_cache_error(e):
                        raise
                    logging.warning("Context cache %s unusable (%s); retrying uncached", used["handle"].name, e)
                    await self.caches.invalidate(used["handle"])

    async def generate(self, role: str, system: str, messages: list[Message],
                       preferred: str | None = None, json_schema: dict | None = None) -> Completion:
        config: dict[str, Any] = {}
        if system:
            config["system_instruction"] = system
        if json_schema:
            config["response_mime_type"] = "application/json"
            config["response_schema"] = json_schema
        async with self._sem:
            resp, model = await model_registry.generate_content(
                role, _to_genai(messages), config=config or None, preferred=preferred,
                max_retries=cfg().models.generate_retries)
        meta = getattr(resp, "usage_metadata", None)
        return Completion(_chunk_text(resp), model, Usage.from_genai(meta) if meta else Usage())


_llm: GenaiLLM | None = None


async def get_llm() -> LLM:
    global _llm
    from v2.authz import get_store
    # Model chains saved in the console (platform/config.model_registry) reach
    # every instance through the cached platform config, without a restart.
    platform_doc = await get_store().get_platform_config_cached()
    model_registry.sync_overrides(platform_doc.get("model_registry") or {})
    if _llm is None:
        _llm = GenaiLLM(caches=llm_cache.ContextCaches(llm_cache.StoreRegistry(get_store),
                                                       model_registry._client))
    return _llm


# ---------------------------------------------------------------------------
# Course-material retrieval (RAG)
# ---------------------------------------------------------------------------

Retriever = Callable[[str, str], Awaitable[str]]


async def _rag_retrieve(course_handle: str, query: str) -> str:
    """v1 RAG, bounded in time. Retrieval failure never blocks tutoring."""
    if not query.strip():
        return ""
    try:
        from rag import retrieve_context
        return await asyncio.wait_for(retrieve_context(course_handle, query), cfg().tutor.rag_timeout_s) or ""
    except Exception as e:  # noqa: BLE001
        logging.warning("RAG retrieval failed for %s: %s", course_handle, e)
        return ""


def get_retriever() -> Retriever:
    return _rag_retrieve


def parse_json(text: str) -> Any:
    """Parse a JSON reply, tolerating a ```json fence around it."""
    t = text.strip()
    if t.startswith("```"):
        t = t.split("\n", 1)[1] if "\n" in t else ""
        t = t.rsplit("```", 1)[0]
    return json.loads(t)
