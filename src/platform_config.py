"""Platform operator parameters, loaded from ``config/platform-config.yaml``.

See the header of that file for the layering (shipped defaults, operator
file via ``AITA_PLATFORM_CONFIG``, Firestore runtime overrides, per-course
overrides). This module covers the first two layers; the runtime overrides
are applied where they are used (``model_registry.set_overrides``,
``v2.usage.quota_status``, media checks).

Modules read parameters at call time through :func:`get`, so tests and a
reload see new values without re-importing anything::

    from platform_config import get as cfg
    cfg().tutor.history_turns

Every key is validated; unknown keys are an error, so a typo in an operator
file fails at startup instead of being silently ignored.
"""

from __future__ import annotations

import copy
import logging
import os
import pathlib
import re
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

DEFAULT_PATH = pathlib.Path(__file__).resolve().parent.parent / "config" / "platform-config.yaml"
ENV_VAR = "AITA_PLATFORM_CONFIG"


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Models(_Section):
    chains: dict[str, list[str]]
    unhealthy_ttl_s: float = Field(ge=0)
    retry_base_delay_s: float = Field(ge=0)
    stream_retries: int = Field(ge=0)
    generate_retries: int = Field(ge=0)
    v2_concurrency: int = Field(ge=1, le=100)
    v1_concurrency: int = Field(ge=1, le=100)


class Auth(_Section):
    access_token_ttl_hours: float = Field(gt=0)
    device_code_ttl_s: int = Field(gt=0)
    device_poll_interval_s: int = Field(ge=1)
    device_slow_down_step_s: int = Field(ge=0)


class Tutor(_Section):
    history_turns: int = Field(ge=0)
    history_chars: int = Field(ge=0)
    answer_chars: int = Field(gt=0)
    output_chars: int = Field(gt=0)
    rubric_chars: int = Field(gt=0)
    rag_chars: int = Field(ge=0)
    snapshot_store_chars: int = Field(gt=0)
    max_images: int = Field(ge=0)
    max_image_bytes: int = Field(ge=0)
    rag_timeout_s: float = Field(gt=0)
    rag_refresh_hours: float = Field(ge=0)
    heartbeat_s: float = Field(gt=0)
    busy_timeout_s: float = Field(gt=0)
    rate_limit_window_s: int = Field(gt=0)
    assessment_enabled: bool
    prior_items: int = Field(ge=0)
    prior_item_chars: int = Field(ge=0)


class Grading(_Section):
    field_chars: int = Field(gt=0)
    heartbeat_s: float = Field(gt=0)
    regrade_requests_per_question: int = Field(default=1, ge=0, le=5)


class Storage(_Section):
    max_assignment_bytes: int = Field(gt=0, le=1_000_000)
    max_submission_bytes: int = Field(gt=0, le=1_000_000)
    submission_answer_chars: int = Field(gt=0)
    submission_output_chars: int = Field(gt=0)
    max_release_bytes: int = Field(gt=0, le=1_000_000)
    workspace_max_cells: int = Field(gt=0)
    workspace_cell_chars: int = Field(gt=0)
    workspace_output_chars: int = Field(gt=0)
    workspace_result_bytes: int = Field(gt=0, le=500_000)


class Cache(_Section):
    ttl_s: dict[str, float]
    max_entries: int = Field(ge=1)
    max_parsed_assignments: int = Field(ge=1)


class ContextCache(_Section):
    enabled: bool
    min_tokens: int = Field(ge=0)
    ttl_s: int = Field(ge=60, le=7 * 24 * 3600)
    create_after_requests: int = Field(ge=1)
    retry_uncacheable_s: int = Field(ge=60)


class Lti(_Section):
    state_ttl_s: int = Field(ge=60, le=3600)
    clock_skew_s: int = Field(ge=0, le=600)
    jwks_cache_s: int = Field(ge=60)
    jwks_refresh_min_s: int = Field(ge=0)
    setup_ticket_ttl_s: int = Field(ge=60, le=24 * 3600)
    require_state_cookie: bool
    http_timeout_s: float = Field(gt=0, le=120)
    score_concurrency: int = Field(ge=1, le=64)
    nrps_max_pages: int = Field(ge=1)


class Blobs(_Section):
    upload_url_ttl_s: int = Field(ge=60, le=7 * 24 * 3600)
    download_url_ttl_s: int = Field(ge=60, le=7 * 24 * 3600)
    max_files_per_check: int = Field(ge=1, le=500)
    sniff_bytes: int = Field(ge=1024, le=10_000_000)
    publish_max_image_mb: float = Field(gt=0)
    lidar_view_px: int = Field(ge=128, le=4096)


class Quota(_Section):
    monthly_tokens: int | None = Field(default=None, ge=0)


class Usage(_Section):
    warn_fraction: float = Field(gt=0, le=1)
    event_retention_days: int = Field(gt=0)
    default_quota: Quota


class MediaKind(_Section):
    types: list[str]
    max_mb: float = Field(gt=0)
    max_seconds: float | None = Field(default=None, gt=0)
    max_points: int | None = Field(default=None, gt=0)
    model_max_px: int | None = Field(default=None, gt=0)
    model_fps: float | None = Field(default=None, gt=0)
    model_resolution: Literal["low", "medium", "high"] | None = None


class MediaLimits(_Section):
    image: MediaKind
    video: MediaKind
    audio: MediaKind
    lidar: MediaKind
    max_attachments_per_message: int = Field(ge=0)
    course_storage_gb: float = Field(gt=0)


class Clients(_Section):
    # Package name -> oldest version the server still serves ("X.Y.Z").
    min_versions: dict[str, str]

    @field_validator("min_versions")
    @classmethod
    def _versions(cls, v: dict[str, str]) -> dict[str, str]:
        for name, ver in v.items():
            if not re.fullmatch(r"\d+\.\d+\.\d+", ver):
                raise ValueError(f"clients.min_versions.{name}: {ver!r} is not X.Y.Z")
        return v


class PlatformConfig(_Section):
    models: Models
    auth: Auth
    tutor: Tutor
    grading: Grading
    storage: Storage
    cache: Cache
    usage: Usage
    context_cache: ContextCache
    lti: Lti
    blobs: Blobs
    media_limits: MediaLimits
    clients: Clients


def deep_merge(base: dict, over: dict) -> dict:
    """Return *base* with *over* merged in (maps merge, everything else replaces)."""
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _read_yaml(path: pathlib.Path) -> dict:
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path}: top level must be a mapping")
    return data


def load(path: str | os.PathLike | None = None, overrides: dict | None = None) -> PlatformConfig:
    """Shipped defaults, then the operator file (*path* or ``$AITA_PLATFORM_CONFIG``), then *overrides*."""
    data = _read_yaml(DEFAULT_PATH)
    operator = path or os.environ.get(ENV_VAR)
    if operator:
        data = deep_merge(data, _read_yaml(pathlib.Path(operator)))
        logging.info("Platform config: operator file %s applied", operator)
    if overrides:
        data = deep_merge(data, overrides)
    return PlatformConfig.model_validate(data)


_current: PlatformConfig | None = None


def get() -> PlatformConfig:
    global _current
    if _current is None:
        _current = load()
    return _current


def use(cfg: PlatformConfig | None) -> None:
    """Install *cfg* as the current config (None: reload from files on next get)."""
    global _current
    _current = cfg


def with_overrides(overrides: dict[str, Any]) -> PlatformConfig:
    """A validated copy of the current config with *overrides* deep-merged (for tests and tools)."""
    return PlatformConfig.model_validate(deep_merge(get().model_dump(), overrides))
