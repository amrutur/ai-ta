"""Platform administration endpoints used by the console (phase 8, step 2).

    GET  /v2/platform/admins                              platform admins
    GET  /v2/platform/settings                            models, default quota, media limits
    PUT  /v2/platform/models          {model_registry}    fail-over chains ({} = defaults)
    PUT  /v2/platform/default-quota   {monthly_tokens}    for orgs without their own quota
    PUT  /v2/platform/media-limits    {media_limits}      platform-wide override (null clears)
    POST /v2/platform/lti/registrations/{id}/check        fetch the LMS's public keys

Orgs, granting admins, LTI registrations and usage have their own modules.
All of these are platform-admin only.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator

import config
import model_registry
from platform_config import get as cfg
from v2.authz import Principal, get_store, require_platform_admin
from v2.lti import jwks as lti_jwks
from v2.media import effective_limits
from v2.schemas import MediaLimitsSet
from v2.store import Store, norm_email

router = APIRouter(prefix="/platform", tags=["v2 platform"])


# ---------------------------------------------------------------------------
# Admins
# ---------------------------------------------------------------------------

@router.get("/admins")
async def list_admins(_: Principal = Depends(require_platform_admin), store: Store = Depends(get_store)):
    """Everyone with platform-admin rights. ``ADMIN_EMAIL`` always is one and can't be revoked here."""
    env_admin = norm_email(config.admin_email or "")
    out = {u["email"]: {"email": u["email"], "name": u.get("name", ""), "source": "granted",
                        "last_seen": u.get("last_seen")}
           for u in await store.list_platform_admins()}
    if env_admin:
        user = await store.get_user(env_admin) or {}
        out[env_admin] = {"email": env_admin, "name": user.get("name", ""), "source": "deployment",
                          "last_seen": user.get("last_seen")}
    return {"admins": sorted(out.values(), key=lambda a: (a["source"] != "deployment", a["email"]))}


# ---------------------------------------------------------------------------
# Settings: models, default quota, media limits
# ---------------------------------------------------------------------------

@router.get("/settings")
async def get_settings(_: Principal = Depends(require_platform_admin), store: Store = Depends(get_store)):
    doc = await store.get_platform_config()
    overrides = doc.get("model_registry") or {}
    defaults = model_registry.default_chains()
    effective = {**defaults, **overrides}
    return {
        "models": {
            "roles": ["tutor", "instructor", "scoring", "utility"],
            "defaults": defaults,
            "overrides": overrides,
            "effective": effective,
            "unhealthy": model_registry.unhealthy_models(),
        },
        "default_quota": {
            "override": (doc.get("default_quota") or {}).get("monthly_tokens"),
            "file_default": cfg().usage.default_quota.monthly_tokens,
        },
        "media_limits": {
            "defaults": cfg().media_limits.model_dump(),
            "override": doc.get("media_limits"),
            "effective": effective_limits(doc, None).model_dump(),
        },
    }


class ModelsSet(BaseModel):
    model_registry: dict[str, list[str]] = Field(
        description="{role_or_alias: [model_id, ...]}; replaces all overrides. {} restores the defaults.")
    probe: bool = Field(default=True, description="Check each model answers before saving")

    @field_validator("model_registry")
    @classmethod
    def clean(cls, v: dict[str, list[str]]) -> dict[str, list[str]]:
        out = {}
        for key, chain in v.items():
            k = key.strip()
            models = [m.strip() for m in chain if isinstance(m, str) and m.strip()]
            if not k:
                raise ValueError("Role names must not be empty.")
            if not models:
                raise ValueError(f"'{k}' needs at least one model.")
            if len(set(models)) != len(models):
                raise ValueError(f"'{k}' lists a model twice.")
            out[k] = models
        return out


@router.put("/models")
async def set_models(body: ModelsSet, principal: Principal = Depends(require_platform_admin),
                     store: Store = Depends(get_store)):
    """Save fail-over chains. With ``probe``, every model listed must answer first."""
    reg = body.model_registry
    if body.probe and reg:
        unique = sorted({m for chain in reg.values() for m in chain})
        results = await asyncio.gather(*(model_registry.probe_model(m) for m in unique))
        failed = {m: detail for m, (ok, detail) in zip(unique, results, strict=True) if not ok}
        if failed:
            raise HTTPException(400, {"message": "Some models did not answer; nothing was saved.",
                                      "unavailable_models": failed})
    await store.update_platform_config({"model_registry": reg})
    model_registry.sync_overrides(reg)
    _invalidate_v1_runners()
    return {"overrides": reg, "effective": {**model_registry.default_chains(), **reg},
            "updated_by": principal.email}


def _invalidate_v1_runners() -> None:
    """v1 agents cache their model; rebuild them so they see the new chains."""
    invalidate = getattr(config, "invalidate_all_runners", None)
    if callable(invalidate):
        invalidate()


class DefaultQuotaSet(BaseModel):
    monthly_tokens: int | None = Field(ge=0, description="null: use the shipped default")


@router.put("/default-quota")
async def set_default_quota(body: DefaultQuotaSet, _: Principal = Depends(require_platform_admin),
                            store: Store = Depends(get_store)):
    value = None if body.monthly_tokens is None else {"monthly_tokens": body.monthly_tokens}
    await store.update_platform_config({"default_quota": value})
    return {"override": body.monthly_tokens, "file_default": cfg().usage.default_quota.monthly_tokens}


@router.put("/media-limits")
async def set_platform_media_limits(body: MediaLimitsSet, _: Principal = Depends(require_platform_admin),
                                    store: Store = Depends(get_store)):
    try:
        limits = effective_limits({"media_limits": body.media_limits}, None)
    except ValueError as e:
        raise HTTPException(422, f"Invalid media limits: {e}") from None
    await store.update_platform_config({"media_limits": body.media_limits})
    return {"override": body.media_limits, "effective": limits.model_dump()}


# ---------------------------------------------------------------------------
# LTI registration check
# ---------------------------------------------------------------------------

@router.post("/lti/registrations/{reg_id}/check")
async def check_registration(reg_id: str, _: Principal = Depends(require_platform_admin),
                             store: Store = Depends(get_store)):
    """Fetch the LMS's public keys, the first thing every launch needs."""
    reg = await store.get_lti_registration(reg_id)
    if reg is None:
        raise HTTPException(404, f"LTI registration '{reg_id}' not found.")
    try:
        data = await lti_jwks.http_fetch(reg["jwks_url"])
        keys = [k.get("kid") for k in (data.get("keys") or []) if isinstance(k, dict)]
    except Exception as e:  # noqa: BLE001 — report any failure to the admin
        return {"ok": False, "jwks_url": reg["jwks_url"], "error": f"{type(e).__name__}: {e}"[:300]}
    if not keys:
        return {"ok": False, "jwks_url": reg["jwks_url"], "error": "The key set has no keys."}
    return {"ok": True, "jwks_url": reg["jwks_url"], "keys": keys}
