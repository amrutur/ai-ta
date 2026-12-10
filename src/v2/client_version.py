"""Notebook-client version check (ARCHITECTURE §8.6).

Clients send ``X-AITA-Client: aita-client/0.1.0 jupyterlab-aita/0.1.0``. A
listed package older than ``clients.min_versions`` (platform-config.yaml)
gets 426 Upgrade Required with the pip command that fixes it. Requests
without the header (the console, LTI launches, scripts) and unknown
packages pass. ``GET /v2/version`` reports the minimums.
"""

from __future__ import annotations

import re

from fastapi import APIRouter, HTTPException, Request

from platform_config import get as cfg

HEADER = "X-AITA-Client"
API_VERSION = 2

_PRODUCT = re.compile(r"([A-Za-z0-9_.-]+)/(\d+)\.(\d+)\.(\d+)")

UPGRADE = {
    "jupyterlab-aita": "pip install -U jupyterlab-aita, then restart JupyterLab",
    "aita-client": "pip install -U aita-client (in Colab: %pip install -U aita-client, then restart the session)",
}

router = APIRouter(tags=["v2"])


def parse(header: str | None) -> dict[str, tuple[int, int, int]]:
    """``"a/1.2.3 b/0.1.0rc1"`` -> ``{"a": (1, 2, 3), "b": (0, 1, 0)}``."""
    return {m[1]: (int(m[2]), int(m[3]), int(m[4])) for m in _PRODUCT.finditer(header or "")}


def _tuple(v: str) -> tuple[int, int, int]:
    a, b, c = (int(x) for x in v.split("."))
    return a, b, c


def too_old(header: str | None) -> tuple[str, str, str] | None:
    """The first package below its minimum, as (name, have, need), else None."""
    mins = cfg().clients.min_versions
    for name, have in parse(header).items():
        need = mins.get(name)
        if need and have < _tuple(need):
            return name, ".".join(map(str, have)), need
    return None


async def check_client(request: Request) -> None:
    """Router dependency: refuse clients older than the server supports."""
    old = too_old(request.headers.get(HEADER))
    if old is None:
        return
    name, have, need = old
    raise HTTPException(426, detail={
        "error": "client_too_old",
        "message": f"This AI-TA server needs {name} {need} or newer (you have {have}). "
                   f"Update: {UPGRADE.get(name, f'pip install -U {name}')}.",
        "package": name, "have": have, "need": need,
    })


@router.get("/version")
async def version() -> dict:
    return {"api": API_VERSION, "min_clients": dict(cfg().clients.min_versions)}
