"""Assemble the /v2 API router.

Mounted by api_server.py when ``ENABLE_V2=1`` (ARCHITECTURE §4). v2 shares
the FastAPI app, session middleware, Firestore client and services with v1.
"""

from fastapi import APIRouter

from v2 import device_auth, routes_me


def build_router() -> APIRouter:
    router = APIRouter(prefix="/v2")
    router.include_router(device_auth.router)
    router.include_router(routes_me.router)
    return router
