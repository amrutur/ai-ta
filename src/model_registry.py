"""
Model registry: maps *roles* to ordered fallback chains of concrete LLM IDs.

Why this exists
---------------
Hard-coding a model ID (e.g. ``gemini-2.5-pro``) means that when the provider
retires the model every request fails with a 404 until someone edits code and
redeploys. Instead, callers ask for a *role* ("tutor", "scoring", ...) and the
registry resolves it to an ordered list of candidate models. At runtime, if a
model comes back as NOT_FOUND / PERMISSION_DENIED, it is marked unhealthy for
a cool-down period and the next candidate in the chain is used.

Configuration layers (later wins)
---------------------------------
1. ``DEFAULT_CHAINS`` below — code defaults, owned by developers.
2. Firestore ``platform/config`` document, field ``model_registry`` —
   ``{role_or_alias: [model_id, ...]}`` — owned by the platform provider and
   editable at runtime via ``POST /update_global_config``.
3. Per-course ``ai_model`` — owned by the instructor. May be a concrete model
   ID *or* the name of any registry entry (alias). It is tried first; the
   role's chain is used as the fallback.

Embedding models are deliberately *not* managed here: a RAG index is bound to
the embedding model that built it, so silently falling back would corrupt
retrieval. See ``rag.EMBEDDING_MODEL_NAME``.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Iterable
from typing import Any

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

# Verified against Vertex AI (location=global) on 2026-12-05.
# gemini-2.5-pro / gemini-2.5-flash return 404 as of that date.
DEFAULT_CHAINS: dict[str, list[str]] = {
    # Interactive student tutoring: latency matters, GA model first.
    "tutor": ["gemini-3.5-flash", "gemini-3-flash-preview"],
    # Instructor assistance (rubric review, question writing).
    "instructor": ["gemini-3.1-pro-preview", "gemini-3.5-flash", "gemini-3-flash-preview"],
    # Per-question and PDF-report scoring.
    "scoring": ["gemini-3.1-pro-preview", "gemini-3.5-flash", "gemini-3-flash-preview"],
    # Small structured-output utility calls (e.g. PDF author extraction).
    "utility": ["gemini-3.5-flash-lite", "gemini-3.5-flash", "gemini-3-flash-preview"],
}

# ADK agent type -> registry role.
AGENT_TYPE_ROLES: dict[str, str] = {
    "student": "tutor",
    "instructor": "instructor",
    "scoring": "scoring",
    "scoring_qa": "scoring",
    "scoring_report": "scoring",
}

# How long a model that returned NOT_FOUND / PERMISSION_DENIED is skipped.
UNHEALTHY_TTL_SECONDS = 30 * 60

# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

_overrides: dict[str, list[str]] = {}
_unhealthy: dict[str, tuple[float, str]] = {}  # model -> (marked_at, reason)


class ModelUnavailableError(Exception):
    """Raised when every candidate model for a request is unavailable."""

    def __init__(self, role: str | None, tried: list[str], last_error: Exception | None = None):
        self.role = role
        self.tried = tried
        self.last_error = last_error
        super().__init__(
            f"No available model for role {role!r}; tried {tried}. Last error: {last_error}"
        )


# ---------------------------------------------------------------------------
# Registry configuration
# ---------------------------------------------------------------------------

def _clean_chain(models: Iterable[Any]) -> list[str]:
    out: list[str] = []
    for m in models or []:
        if isinstance(m, str) and m.strip() and m.strip() not in out:
            out.append(m.strip())
    return out


def set_overrides(overrides: dict[str, Iterable[str]] | None) -> None:
    """Replace platform-level overrides (typically loaded from Firestore)."""
    global _overrides
    cleaned: dict[str, list[str]] = {}
    for key, chain in (overrides or {}).items():
        c = _clean_chain(chain)
        if isinstance(key, str) and key.strip() and c:
            cleaned[key.strip()] = c
    _overrides = cleaned
    logging.info("Model registry overrides set: %s", _overrides)


def get_registry() -> dict[str, list[str]]:
    """Return the effective registry (defaults merged with overrides)."""
    reg = {k: list(v) for k, v in DEFAULT_CHAINS.items()}
    reg.update({k: list(v) for k, v in _overrides.items()})
    return reg


def role_for_agent_type(agent_type: str) -> str:
    return AGENT_TYPE_ROLES.get(agent_type, "tutor")


# ---------------------------------------------------------------------------
# Health tracking
# ---------------------------------------------------------------------------

def is_healthy(model: str) -> bool:
    entry = _unhealthy.get(model)
    if not entry:
        return True
    if time.monotonic() - entry[0] > UNHEALTHY_TTL_SECONDS:
        _unhealthy.pop(model, None)
        return True
    return False


def mark_unhealthy(model: str, reason: str = "") -> bool:
    """Mark *model* unhealthy. Returns True if it was not already marked."""
    newly = is_healthy(model)
    _unhealthy[model] = (time.monotonic(), reason[:500])
    return newly


def mark_healthy(model: str) -> None:
    _unhealthy.pop(model, None)


def unhealthy_models() -> dict[str, dict[str, Any]]:
    now = time.monotonic()
    return {
        m: {"seconds_ago": int(now - t), "reason": r}
        for m, (t, r) in list(_unhealthy.items())
        if is_healthy(m) is False
    }


def reset_state() -> None:
    """Clear overrides and health state (used by tests)."""
    _overrides.clear()
    _unhealthy.clear()


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------

def resolve_chain(role: str, preferred: str | None = None) -> list[str]:
    """Return the ordered candidate models for *role*.

    *preferred* (e.g. a course's ``ai_model``) is tried first. It may be a
    concrete model ID or the name of a registry entry. Unhealthy models are
    moved to the end rather than dropped, so that if *everything* is marked
    unhealthy we still attempt something instead of failing outright.
    """
    reg = get_registry()
    chain: list[str] = []
    if preferred:
        preferred = preferred.strip()
        chain.extend(reg.get(preferred, [preferred]))
    chain.extend(reg.get(role, DEFAULT_CHAINS["tutor"]))
    chain = _clean_chain(chain)
    healthy = [m for m in chain if is_healthy(m)]
    sick = [m for m in chain if not is_healthy(m)]
    return healthy + sick


def primary_model(role: str, preferred: str | None = None) -> str:
    return resolve_chain(role, preferred)[0]


def next_model(role: str, exclude: Iterable[str]) -> str | None:
    """First healthy model in *role*'s chain not in *exclude*."""
    excluded = set(exclude)
    for m in resolve_chain(role):
        if m not in excluded and is_healthy(m):
            return m
    return None


# ---------------------------------------------------------------------------
# Error classification
# ---------------------------------------------------------------------------

def _status_code(exc: Exception) -> int | None:
    for attr in ("code", "status_code"):
        val = getattr(exc, attr, None)
        if isinstance(val, int):
            return val
    return None


def is_model_unavailable(exc: BaseException) -> bool:
    """True if *exc* means "this model ID cannot be used" (retired, no access).

    Matches google-genai ``ClientError`` 404/403 and the equivalent
    google-api-core exceptions, but only when the message is about a model —
    a 404 for a missing ``gs://`` file must not trigger a model fallback.
    """
    msg = str(exc).lower()
    code = _status_code(exc)  # type: ignore[arg-type]
    cls = type(exc).__name__
    about_model = "model" in msg
    if code in (404, 403) and about_model:
        return True
    if cls in ("NotFound", "PermissionDenied") and about_model:
        return True
    if ("404" in msg or "not_found" in msg) and "publisher model" in msg:
        return True
    return False


def is_resource_exhausted(exc: BaseException) -> bool:
    if type(exc).__name__ == "ResourceExhausted" or _status_code(exc) == 429:  # type: ignore[arg-type]
        return True
    msg = str(exc).lower()
    return "429" in msg or "resource_exhausted" in msg or "resource exhausted" in msg


# ---------------------------------------------------------------------------
# Direct (non-ADK) calls
# ---------------------------------------------------------------------------

_genai_client = None


def _client():
    """Lazily build a google-genai client configured like ADK's.

    Uses the same env vars as ADK (GOOGLE_GENAI_USE_VERTEXAI,
    GOOGLE_CLOUD_PROJECT, GOOGLE_CLOUD_LOCATION — defaulting to ``global``)
    so a model that works for the agents also works here.
    """
    global _genai_client
    if _genai_client is None:
        from google import genai
        _genai_client = genai.Client()
    return _genai_client


RETRY_BASE_DELAY_S = 2.0
_sleep = asyncio.sleep  # patched in tests


def _note_unavailable(role: str, model: str, exc: Exception) -> None:
    if mark_unhealthy(model, str(exc)):
        logging.error("MODEL_UNAVAILABLE role=%s model=%s: %s", role, model, exc)


async def generate_content(role: str, contents: Any, config: Any = None,
                           preferred: str | None = None, max_retries: int = 0) -> tuple[Any, str]:
    """Call ``generate_content`` with fallback across *role*'s chain.

    Returns ``(response, model_used)``. A 429 is retried on the same model up
    to *max_retries* times with exponential backoff. Raises
    ``ModelUnavailableError`` if every candidate is unavailable; other errors
    propagate unchanged.
    """
    tried: list[str] = []
    last: Exception | None = None
    for model in resolve_chain(role, preferred):
        tried.append(model)
        attempt = 0
        while True:
            try:
                resp = await _client().aio.models.generate_content(
                    model=model, contents=contents, config=config,
                )
                return resp, model
            except Exception as exc:  # noqa: BLE001
                if is_resource_exhausted(exc) and attempt < max_retries:
                    await _sleep(RETRY_BASE_DELAY_S * 2 ** attempt)
                    attempt += 1
                    continue
                if not is_model_unavailable(exc):
                    raise
                last = exc
                _note_unavailable(role, model, exc)
                break
    raise ModelUnavailableError(role, tried, last)


async def generate_content_stream(role: str, contents: Any, config: Any = None,
                                  preferred: str | None = None, max_retries: int = 2):
    """Streaming ``generate_content`` with the same fallback as above.

    Yields ``(chunk, model_used)``. Fallback and 429 retries only happen
    before the first chunk arrives: once text has reached the caller,
    switching models would produce a spliced reply, so later errors
    propagate.
    """
    tried: list[str] = []
    last: Exception | None = None
    for model in resolve_chain(role, preferred):
        tried.append(model)
        attempt = 0
        while True:
            try:
                stream = await _client().aio.models.generate_content_stream(
                    model=model, contents=contents, config=config,
                )
                it = stream.__aiter__()
                first = await it.__anext__()
            except StopAsyncIteration:
                return
            except Exception as exc:  # noqa: BLE001
                if is_resource_exhausted(exc) and attempt < max_retries:
                    await _sleep(RETRY_BASE_DELAY_S * 2 ** attempt)
                    attempt += 1
                    continue
                if not is_model_unavailable(exc):
                    raise
                last = exc
                _note_unavailable(role, model, exc)
                break
            yield first, model
            async for chunk in it:
                yield chunk, model
            return
    raise ModelUnavailableError(role, tried, last)


async def probe_model(model: str, timeout_s: float = 30.0) -> tuple[bool, str]:
    """Send a tiny request to *model*. Returns ``(ok, detail)``.

    Only "model unavailable" errors count as failure; a 429 or transient
    error means the model exists, so it is reported as ok.
    """
    try:
        await asyncio.wait_for(
            _client().aio.models.generate_content(
                model=model, contents="ping", config={"max_output_tokens": 8},
            ),
            timeout=timeout_s,
        )
        mark_healthy(model)
        return True, "ok"
    except Exception as exc:  # noqa: BLE001
        if is_model_unavailable(exc):
            mark_unhealthy(model, str(exc))
            return False, f"model unavailable: {exc}"
        return True, f"reachable (non-fatal error: {type(exc).__name__})"
