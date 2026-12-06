"""Explicit context caches (v2.llm_cache) and their use by GenaiLLM.stream."""

from types import SimpleNamespace

import pytest

import model_registry
import platform_config
from v2 import llm_cache
from v2.llm import GenaiLLM, Message

SYSTEM = "You are a tutor.\n" + "Course material. " * 2000          # ~8k tokens: worth caching
FIG = {"file_data": {"file_uri": "gs://b/fig.png", "mime_type": "image/png"}}
PREFIX = [Message("user", [{"text": "{The question's figures are}"}, FIG]), Message("model", [{"text": "ok"}])]


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


class FakeClient:
    """``client.aio.models.generate_content_stream`` and ``client.aio.caches``."""

    def __init__(self):
        self.created, self.updated, self.calls = [], [], []
        self.fail_create: Exception | None = None
        self.unavailable: set[str] = set()
        self.expired: set[str] = set()
        caches, models = SimpleNamespace(), SimpleNamespace()
        caches.create, caches.update = self._create, self._update
        models.generate_content_stream = self._stream
        self.aio = SimpleNamespace(caches=caches, models=models)

    async def _create(self, model, config):
        if self.fail_create:
            raise self.fail_create
        name = f"cachedContents/{len(self.created) + 1}"
        self.created.append({"model": model, "config": config, "name": name})
        return SimpleNamespace(name=name, usage_metadata=SimpleNamespace(total_token_count=8123))

    async def _update(self, name, config):
        self.updated.append((name, config.ttl))

    async def _stream(self, model, contents, config):
        self.calls.append({"model": model, "contents": contents, "config": config})
        if model in self.unavailable:
            raise RuntimeError(f"404 NOT_FOUND Publisher model {model} was not found")
        name = (config or {}).get("cached_content")
        if name in self.expired:
            raise RuntimeError(f"400 INVALID_ARGUMENT CachedContent {name} not found or expired")

        async def gen():
            meta = SimpleNamespace(prompt_token_count=8300, candidates_token_count=5,
                                   cached_content_token_count=8123 if name else 0, thoughts_token_count=0)
            part = SimpleNamespace(text="Hint.", thought=False)
            yield SimpleNamespace(candidates=[SimpleNamespace(content=SimpleNamespace(parts=[part]))],
                                  usage_metadata=meta)
        return gen()


@pytest.fixture
def env(monkeypatch):
    client, clock, reg = FakeClient(), Clock(), llm_cache.MemoryRegistry()
    monkeypatch.setattr(model_registry, "_genai_client", client)
    model_registry.reset_state()
    model_registry.set_overrides({"tutor": ["m-primary", "m-backup"]})
    caches = llm_cache.ContextCaches(reg, lambda: client, clock)
    yield SimpleNamespace(client=client, clock=clock, reg=reg, caches=caches, llm=GenaiLLM(caches=caches))
    model_registry.set_overrides(None)
    model_registry.reset_state()


def run(coro):
    import asyncio
    return asyncio.run(coro)


async def turn(llm, message="Am I right?", label="c1/hw1/q1", system=SYSTEM, prefix=PREFIX):
    return [ev async for ev in llm.stream("tutor", system, [Message.text("user", message)],
                                          prefix=prefix, cache_label=label)]


# ---------------------------------------------------------------------------
# ContextCaches
# ---------------------------------------------------------------------------

def test_created_after_repeated_use_then_shared(env):
    c = env.caches
    assert run(c.lookup("m1", SYSTEM, PREFIX, "q1")) is None          # first request: wait and see
    h = run(c.lookup("m1", SYSTEM, PREFIX, "q1"))
    assert h.created and h.name == "cachedContents/1" and h.tokens == 8123
    cfg = env.client.created[0]["config"]
    assert cfg.system_instruction == SYSTEM and cfg.ttl == "1800s" and cfg.display_name == "q1"
    assert cfg.contents[0].parts[1].file_data.file_uri == "gs://b/fig.png"
    again = run(c.lookup("m1", SYSTEM, PREFIX, "q1"))
    assert again.name == h.name and not again.created
    # Another Cloud Run instance finds it in the registry instead of creating its own.
    other = llm_cache.ContextCaches(env.reg, lambda: env.client, env.clock)
    assert run(other.lookup("m1", SYSTEM, PREFIX, "q1")).name == h.name
    assert len(env.client.created) == 1


def test_key_covers_model_system_and_figures(env):
    k = llm_cache.cache_key
    base = k("m1", SYSTEM, PREFIX)
    assert base != k("m2", SYSTEM, PREFIX) != k("m1", SYSTEM + "x", PREFIX)
    other_fig = [Message("user", [{"text": "{The question's figures are}"},
                                  {"file_data": {"file_uri": "gs://b/other.png", "mime_type": "image/png"}}]),
                 PREFIX[1]]
    assert base != k("m1", SYSTEM, other_fig)


def test_small_prefixes_and_disabled(env):
    for _ in range(3):
        assert run(env.caches.lookup("m1", "short system", [], "q")) is None
    assert env.caches.stats["skipped_small"] == 3 and env.client.created == []
    platform_config.use(platform_config.with_overrides({"context_cache": {"enabled": False}}))
    for _ in range(3):
        assert run(env.caches.lookup("m1", SYSTEM, PREFIX, "q")) is None
    assert env.client.created == []


def test_request_window(env):
    run(env.caches.lookup("m1", SYSTEM, PREFIX, "q"))
    env.clock.t += 1801                                                   # outside the window
    assert run(env.caches.lookup("m1", SYSTEM, PREFIX, "q")) is None
    assert run(env.caches.lookup("m1", SYSTEM, PREFIX, "q")).created


def test_extended_while_used_and_expires_when_idle(env):
    c = env.caches
    run(c.lookup("m1", SYSTEM, PREFIX, "q"))
    h = run(c.lookup("m1", SYSTEM, PREFIX, "q"))
    env.clock.t += 600
    run(c.lookup("m1", SYSTEM, PREFIX, "q"))
    assert env.client.updated == []                                       # plenty of time left
    env.clock.t += 400                                                    # 800 s left < ttl/2
    run(c.lookup("m1", SYSTEM, PREFIX, "q"))
    assert env.client.updated == [(h.name, "1800s")]
    env.clock.t += 1800 + 1                                               # idle past expiry
    assert run(c.lookup("m1", SYSTEM, PREFIX, "q")) is None               # counts as a new request
    assert run(c.lookup("m1", SYSTEM, PREFIX, "q")).name == "cachedContents/2"


def test_failed_create_is_remembered(env):
    env.client.fail_create = RuntimeError("400 Cached content is too small. min_total_token_count=4096")
    for _ in range(4):
        assert run(env.caches.lookup("m1", SYSTEM, PREFIX, "q")) is None
    assert env.caches.stats["failed"] == 1
    doc = next(iter(env.reg.docs.values()))
    assert doc["name"] is None and "too small" in doc["error"]
    env.client.fail_create = None
    env.clock.t += 86401
    run(env.caches.lookup("m1", SYSTEM, PREFIX, "q"))
    assert run(env.caches.lookup("m1", SYSTEM, PREFIX, "q")).created


# ---------------------------------------------------------------------------
# GenaiLLM.stream
# ---------------------------------------------------------------------------

def test_stream_uses_the_cache_once_it_exists(env):
    first = run(turn(env.llm))
    call = env.client.calls[-1]
    assert call["config"] == {"system_instruction": SYSTEM} and len(call["contents"]) == 3  # prefix + message
    assert first[0].cache is None
    second = run(turn(env.llm, "And now?"))
    call = env.client.calls[-1]
    assert call["config"] == {"cached_content": "cachedContents/1"} and len(call["contents"]) == 1
    assert second[0].cache == {"name": "cachedContents/1", "created": True, "tokens": 8123, "model": "m-primary"}
    assert second[0].usage.cached_tokens == 8123
    third = run(turn(env.llm, "Thanks"))
    assert third[0].cache["created"] is False


def test_no_label_means_no_cache(env):
    for _ in range(3):
        run(turn(env.llm, label=None))
    assert env.client.created == [] and all("system_instruction" in c["config"] for c in env.client.calls)


def test_fallback_model_gets_the_full_request(env):
    run(turn(env.llm))
    run(turn(env.llm))                                         # cache on m-primary exists
    env.client.unavailable.add("m-primary")
    evs = run(turn(env.llm, "Hello?"))
    assert evs[0].model == "m-backup"
    call = env.client.calls[-1]
    assert call["model"] == "m-backup" and call["config"] == {"system_instruction": SYSTEM}
    assert len(call["contents"]) == 3


def test_expired_cache_is_dropped_and_the_turn_resent(env):
    run(turn(env.llm))
    run(turn(env.llm))
    env.client.expired.add("cachedContents/1")
    evs = run(turn(env.llm, "Still there?"))
    assert "".join(e.text for e in evs) == "Hint."
    assert env.client.calls[-1]["config"] == {"system_instruction": SYSTEM}
    doc = next(iter(env.reg.docs.values()))
    assert doc["name"] is None and "invalidated_at" in doc
