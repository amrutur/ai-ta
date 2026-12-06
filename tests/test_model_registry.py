"""
Tests for model_registry and the model-fallback path in agent_service.

No real LLM calls: google-genai errors are constructed directly and the
ADK runner is a MagicMock.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from google.genai import errors as genai_errors
from google.genai import types

import model_registry
import platform_config
from agent_service import public_error_message, run_agent_and_get_response


def _not_found(model="gemini-2.5-pro"):
    return genai_errors.ClientError(404, {"error": {
        "code": 404,
        "message": f"Publisher model `projects/p/locations/global/publishers/google/models/{model}` "
                   "was not found or your project does not have access to it.",
        "status": "NOT_FOUND",
    }})


def _content():
    return types.Content(role="user", parts=[types.Part.from_text(text="hi")])


def _event(text):
    ev = MagicMock()
    ev.content = MagicMock()
    ev.content.parts = [SimpleNamespace(text=text, thought=None)]
    ev.is_final_response.return_value = True
    return ev


@pytest.fixture(autouse=True)
def _clean_registry():
    model_registry.reset_state()
    yield
    model_registry.reset_state()


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------

class TestResolveChain:
    def test_defaults_per_role(self):
        assert model_registry.resolve_chain("tutor") == model_registry.default_chains()["tutor"]

    def test_preferred_model_goes_first(self):
        chain = model_registry.resolve_chain("tutor", "my-model")
        assert chain[0] == "my-model"
        assert chain[1:] == model_registry.default_chains()["tutor"]

    def test_preferred_alias_expands(self):
        model_registry.set_overrides({"premium": ["big-a", "big-b"]})
        chain = model_registry.resolve_chain("tutor", "premium")
        assert chain[:2] == ["big-a", "big-b"]

    def test_override_replaces_role(self):
        model_registry.set_overrides({"tutor": ["x", "y"]})
        assert model_registry.resolve_chain("tutor") == ["x", "y"]

    def test_dedupes(self):
        first = model_registry.default_chains()["tutor"][0]
        chain = model_registry.resolve_chain("tutor", first)
        assert chain.count(first) == 1

    def test_unhealthy_moved_to_end(self):
        model_registry.set_overrides({"tutor": ["a", "b", "c"]})
        model_registry.mark_unhealthy("a")
        assert model_registry.resolve_chain("tutor") == ["b", "c", "a"]

    def test_unhealthy_preferred_is_skipped(self):
        model_registry.mark_unhealthy("gemini-2.5-pro")
        assert model_registry.primary_model("tutor", "gemini-2.5-pro") != "gemini-2.5-pro"

    def test_unhealthy_expires(self, monkeypatch):
        platform_config.use(platform_config.with_overrides({"models": {"unhealthy_ttl_s": 60}}))
        model_registry.mark_unhealthy("a")
        assert not model_registry.is_healthy("a")
        marked, reason = model_registry._unhealthy["a"]
        model_registry._unhealthy["a"] = (marked - 61, reason)
        assert model_registry.is_healthy("a")

    def test_next_model_excludes(self):
        model_registry.set_overrides({"tutor": ["a", "b", "c"]})
        assert model_registry.next_model("tutor", ["a"]) == "b"
        assert model_registry.next_model("tutor", ["a", "b", "c"]) is None

    def test_set_overrides_ignores_junk(self):
        model_registry.set_overrides({"": ["a"], "ok": [], "good": [" m ", "", None]})
        assert "good" in model_registry.get_registry()
        assert model_registry.get_registry()["good"] == ["m"]
        assert "ok" not in model_registry._overrides


# ---------------------------------------------------------------------------
# Error classification
# ---------------------------------------------------------------------------

class TestClassification:
    def test_genai_404_model_is_unavailable(self):
        assert model_registry.is_model_unavailable(_not_found())

    def test_genai_403_model_is_unavailable(self):
        exc = genai_errors.ClientError(403, {"error": {
            "code": 403, "message": "Permission denied on model foo", "status": "PERMISSION_DENIED"}})
        assert model_registry.is_model_unavailable(exc)

    def test_404_for_file_is_not_model_error(self):
        exc = genai_errors.ClientError(404, {"error": {
            "code": 404, "message": "gs://bucket/x.pdf not found", "status": "NOT_FOUND"}})
        assert not model_registry.is_model_unavailable(exc)

    def test_string_form_from_user_report(self):
        exc = Exception("404 NOT_FOUND. Publisher model `projects/x/.../gemini-2.5-pro` was not found")
        assert model_registry.is_model_unavailable(exc)

    def test_429(self):
        assert model_registry.is_resource_exhausted(Exception("429 RESOURCE_EXHAUSTED"))
        assert not model_registry.is_model_unavailable(Exception("429 RESOURCE_EXHAUSTED"))


# ---------------------------------------------------------------------------
# Runtime fallback in run_agent_and_get_response
# ---------------------------------------------------------------------------

class TestRunnerFallback:
    def _runner(self, fail_models):
        runner = MagicMock()
        runner.agent = SimpleNamespace(name="ai_tutor_agent", model="gemini-2.5-pro")
        calls = []

        async def stream(**kwargs):
            calls.append(runner.agent.model)
            if runner.agent.model in fail_models:
                raise _not_found(runner.agent.model)
            yield _event(f"answer from {runner.agent.model}")

        runner.run_async = stream
        return runner, calls

    async def test_falls_back_and_sticks(self):
        model_registry.set_overrides({"tutor": ["good-model"]})
        runner, calls = self._runner({"gemini-2.5-pro"})
        with patch("agent_service._notify_model_unavailable"):
            text = await run_agent_and_get_response("s", "u", _content(), runner)
        assert text == "answer from good-model"
        assert calls == ["gemini-2.5-pro", "good-model"]
        assert runner.agent.model == "good-model"
        assert not model_registry.is_healthy("gemini-2.5-pro")

        # Second request goes straight to the working model.
        calls.clear()
        await run_agent_and_get_response("s", "u", _content(), runner)
        assert calls == ["good-model"]

    async def test_all_fail_raises_model_unavailable(self):
        model_registry.set_overrides({"tutor": ["bad-1", "bad-2"]})
        runner, calls = self._runner({"gemini-2.5-pro", "bad-1", "bad-2"})
        with patch("agent_service._notify_model_unavailable"):
            with pytest.raises(model_registry.ModelUnavailableError) as ei:
                await run_agent_and_get_response("s", "u", _content(), runner)
        assert ei.value.tried == ["gemini-2.5-pro", "bad-1", "bad-2"]

    async def test_concurrent_failures_do_not_blame_fallback(self):
        """Two in-flight requests fail on the same dead model; only the dead
        model may be marked unhealthy, and both must succeed on the fallback."""
        import asyncio
        model_registry.set_overrides({"tutor": ["good-model", "other"]})
        runner = MagicMock()
        runner.agent = SimpleNamespace(name="ai_tutor_agent", model="gemini-2.5-pro")
        gate = asyncio.Event()
        started = []

        async def stream(**kwargs):
            model = runner.agent.model
            if model == "gemini-2.5-pro":
                started.append(1)
                if len(started) == 2:
                    gate.set()
                await gate.wait()  # both requests are in flight on the dead model
                raise _not_found(model)
            yield _event(f"answer from {model}")

        runner.run_async = stream
        with patch("agent_service._notify_model_unavailable"):
            results = await asyncio.gather(
                run_agent_and_get_response("s1", "u", _content(), runner),
                run_agent_and_get_response("s2", "u", _content(), runner),
            )
        assert results == ["answer from good-model"] * 2
        assert model_registry.is_healthy("good-model")
        assert not model_registry.is_healthy("gemini-2.5-pro")

    async def test_non_model_errors_propagate(self):
        runner = MagicMock()
        runner.agent = SimpleNamespace(name="ai_tutor_agent", model="m")

        async def stream(**kwargs):
            raise ValueError("boom")
            yield  # pragma: no cover

        runner.run_async = stream
        with pytest.raises(ValueError):
            await run_agent_and_get_response("s", "u", _content(), runner)

    async def test_skips_thought_parts_and_none_text(self):
        runner = MagicMock()
        ev = MagicMock()
        ev.content = MagicMock()
        ev.content.parts = [
            SimpleNamespace(text="thinking...", thought=True),
            SimpleNamespace(text=None, thought=None),
            SimpleNamespace(text="final", thought=None),
        ]
        ev.is_final_response.return_value = True

        async def stream(**kwargs):
            yield ev

        runner.run_async = stream
        assert await run_agent_and_get_response("s", "u", _content(), runner) == "final"


# ---------------------------------------------------------------------------
# User-facing messages
# ---------------------------------------------------------------------------

class TestPublicErrorMessage:
    def test_model_unavailable_hides_project(self):
        msg = public_error_message(_not_found())
        assert "temporarily unavailable" in msg
        assert "projects/" not in msg

    def test_wrapped_model_unavailable(self):
        msg = public_error_message(model_registry.ModelUnavailableError("tutor", ["a"], _not_found()))
        assert "temporarily unavailable" in msg

    def test_busy(self):
        assert "busy" in public_error_message(Exception("429 RESOURCE_EXHAUSTED"))

    def test_generic_has_ref_and_no_detail(self):
        msg = public_error_message(RuntimeError("secret internal detail"))
        assert "ref " in msg
        assert "secret internal detail" not in msg


# ---------------------------------------------------------------------------
# Direct generate_content with fallback
# ---------------------------------------------------------------------------

class TestGenerateContent:
    async def test_falls_back(self):
        model_registry.set_overrides({"utility": ["dead", "alive"]})
        gen = AsyncMock(side_effect=[_not_found("dead"), "RESP"])
        client = MagicMock()
        client.aio.models.generate_content = gen
        with patch.object(model_registry, "_client", return_value=client):
            resp, used = await model_registry.generate_content("utility", "prompt")
        assert (resp, used) == ("RESP", "alive")
        assert [c.kwargs["model"] for c in gen.call_args_list] == ["dead", "alive"]

    async def test_other_errors_propagate(self):
        model_registry.set_overrides({"utility": ["a", "b"]})
        client = MagicMock()
        client.aio.models.generate_content = AsyncMock(side_effect=RuntimeError("x"))
        with patch.object(model_registry, "_client", return_value=client):
            with pytest.raises(RuntimeError):
                await model_registry.generate_content("utility", "prompt")

    async def test_probe(self):
        client = MagicMock()
        client.aio.models.generate_content = AsyncMock(side_effect=_not_found("gone"))
        with patch.object(model_registry, "_client", return_value=client):
            ok, _ = await model_registry.probe_model("gone")
        assert not ok
        assert not model_registry.is_healthy("gone")

    async def test_probe_429_counts_as_reachable(self):
        client = MagicMock()
        client.aio.models.generate_content = AsyncMock(side_effect=Exception("429 RESOURCE_EXHAUSTED"))
        with patch.object(model_registry, "_client", return_value=client):
            ok, _ = await model_registry.probe_model("busy")
        assert ok

    async def test_retries_429_when_asked(self, monkeypatch):
        monkeypatch.setattr(model_registry, "_sleep", AsyncMock())
        model_registry.set_overrides({"utility": ["m"]})
        client = MagicMock()
        client.aio.models.generate_content = AsyncMock(side_effect=[Exception("429 RESOURCE_EXHAUSTED"), "OK"])
        with patch.object(model_registry, "_client", return_value=client):
            assert await model_registry.generate_content("utility", "p", max_retries=2) == ("OK", "m")


# ---------------------------------------------------------------------------
# Streaming with fallback
# ---------------------------------------------------------------------------

def _stream_of(*chunks, fail_after=None):
    async def gen():
        for i, c in enumerate(chunks):
            if fail_after is not None and i == fail_after:
                raise RuntimeError("mid-stream")
            yield c
    return gen()


class TestGenerateContentStream:
    async def _collect(self, role="tutor", **kw):
        return [x async for x in model_registry.generate_content_stream(role, "p", **kw)]

    async def test_falls_back_before_first_chunk(self):
        model_registry.set_overrides({"tutor": ["dead", "alive"]})
        client = MagicMock()
        client.aio.models.generate_content_stream = AsyncMock(
            side_effect=[_not_found("dead"), _stream_of("a", "b")])
        with patch.object(model_registry, "_client", return_value=client):
            out = await self._collect()
        assert out == [("a", "alive"), ("b", "alive")]
        assert not model_registry.is_healthy("dead")

    async def test_error_on_first_chunk_falls_back(self):
        model_registry.set_overrides({"tutor": ["dead", "alive"]})

        async def dead_stream():
            raise _not_found("dead")
            yield  # pragma: no cover

        client = MagicMock()
        client.aio.models.generate_content_stream = AsyncMock(side_effect=[dead_stream(), _stream_of("x")])
        with patch.object(model_registry, "_client", return_value=client):
            assert await self._collect() == [("x", "alive")]

    async def test_mid_stream_error_propagates(self):
        model_registry.set_overrides({"tutor": ["m1", "m2"]})
        client = MagicMock()
        client.aio.models.generate_content_stream = AsyncMock(return_value=_stream_of("a", "b", fail_after=1))
        with patch.object(model_registry, "_client", return_value=client):
            with pytest.raises(RuntimeError, match="mid-stream"):
                await self._collect()
        assert client.aio.models.generate_content_stream.await_count == 1

    async def test_429_retried_then_all_dead(self, monkeypatch):
        sleep = AsyncMock()
        monkeypatch.setattr(model_registry, "_sleep", sleep)
        model_registry.set_overrides({"tutor": ["m1"]})
        client = MagicMock()
        client.aio.models.generate_content_stream = AsyncMock(
            side_effect=[Exception("429 RESOURCE_EXHAUSTED"), _not_found("m1")])
        with patch.object(model_registry, "_client", return_value=client):
            with pytest.raises(model_registry.ModelUnavailableError):
                await self._collect()
        assert sleep.await_count == 1

    async def test_empty_stream(self):
        client = MagicMock()
        client.aio.models.generate_content_stream = AsyncMock(return_value=_stream_of())
        with patch.object(model_registry, "_client", return_value=client):
            assert await self._collect() == []


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------

class TestPlatformConfigDb:
    async def test_save_replaces_fields_wholesale(self):
        from database import save_platform_config
        db = MagicMock()
        doc = db.collection.return_value.document.return_value
        doc.set = AsyncMock()
        await save_platform_config(db, {"model_registry": {"tutor": ["a"]}})
        db.collection.assert_called_with("platform")
        doc.set.assert_awaited_once_with({"model_registry": {"tutor": ["a"]}}, merge=["model_registry"])

    async def test_load_missing_returns_empty(self, mock_db):
        from database import load_platform_config
        mock_db.collection.return_value.document.return_value.get.return_value.exists = False
        assert await load_platform_config(mock_db) == {}
