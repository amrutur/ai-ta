"""config/platform-config.yaml: loading, layering and validation."""

import asyncio

import pytest
from pydantic import ValidationError

import platform_config


def test_shipped_file_is_complete_and_valid():
    cfg = platform_config.load()
    assert cfg.tutor.history_turns == 20
    assert cfg.models.chains["tutor"][0] == "gemini-3.5-flash"
    assert cfg.media_limits.lidar.max_points == 2_000_000
    assert cfg.usage.default_quota.monthly_tokens is None


def test_operator_file_is_deep_merged(tmp_path, monkeypatch):
    f = tmp_path / "ops.yaml"
    f.write_text("tutor:\n  history_turns: 8\nmedia_limits:\n  video:\n    max_mb: 500\n")
    monkeypatch.setenv(platform_config.ENV_VAR, str(f))
    cfg = platform_config.load()
    assert cfg.tutor.history_turns == 8 and cfg.tutor.history_chars == 40000
    assert cfg.media_limits.video.max_mb == 500 and cfg.media_limits.video.max_seconds == 120


@pytest.mark.parametrize("override", [
    {"tutor": {"histroy_turns": 8}},              # typo: unknown key
    {"tutor": {"history_turns": -1}},
    {"storage": {"max_assignment_bytes": 2_000_000}},  # above Firestore's 1 MiB
    {"media_limits": {"image": {"max_mb": 0}}},
])
def test_invalid_values_are_rejected(override):
    with pytest.raises(ValidationError):
        platform_config.load(overrides=override)


def test_modules_read_values_at_call_time():
    from v2 import tutor
    platform_config.use(platform_config.with_overrides({"tutor": {"history_turns": 2}}))
    turns = [{"role": r, "text": t} for r, t in [("student", "a"), ("tutor", "b"), ("student", "c"), ("tutor", "d")]]
    assert [m.plain_text() for m in tutor.history_messages(turns)] == ["c", "d"]


def test_default_quota_layering():
    from tests.v2.fake_firestore import FakeFirestore, FieldFilter, Increment
    from v2 import cache, usage
    from v2.store import Store
    store = Store(FakeFirestore(), FieldFilter, Increment)
    platform_config.use(platform_config.with_overrides({"usage": {"default_quota": {"monthly_tokens": 700}}}))
    assert asyncio.run(usage.quota_status(store, {})).limit == 700           # YAML default
    store.db.seed("platform/config", {"default_quota": {"monthly_tokens": 900}})
    cache.clear()
    assert asyncio.run(usage.quota_status(store, {})).limit == 900           # Firestore runtime override
