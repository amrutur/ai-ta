"""Assemble the /v2 API router.

Mounted by api_server.py when ``ENABLE_V2=1`` (ARCHITECTURE §4). v2 shares
the FastAPI app, session middleware, Firestore client and services with v1.
"""

from fastapi import APIRouter, Depends

from v2 import (
    client_version,
    device_auth,
    routes_assignments,
    routes_authoring,
    routes_blobs,
    routes_courses,
    routes_me,
    routes_orgs,
    routes_platform,
    routes_projects,
    routes_regrades,
    routes_submissions,
    routes_threads,
    routes_usage,
    routes_workspace,
)
from v2.lti import routes as lti_routes
from v2.lti import routes_course as lti_course_routes


def build_router() -> APIRouter:
    router = APIRouter(prefix="/v2", dependencies=[Depends(client_version.check_client)])
    router.include_router(client_version.router)
    router.include_router(device_auth.router)
    router.include_router(routes_me.router)
    router.include_router(routes_orgs.router)
    router.include_router(routes_platform.router)
    router.include_router(routes_courses.router)
    router.include_router(routes_courses.join_router)
    router.include_router(routes_assignments.router)
    router.include_router(routes_threads.router)
    router.include_router(routes_submissions.router)
    router.include_router(routes_projects.router)
    router.include_router(routes_regrades.router)
    router.include_router(routes_authoring.router)
    router.include_router(routes_usage.router)
    router.include_router(routes_workspace.router)
    router.include_router(routes_blobs.router)
    router.include_router(lti_routes.router)
    router.include_router(lti_course_routes.router)
    return router
