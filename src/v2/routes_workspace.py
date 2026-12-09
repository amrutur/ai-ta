"""Workspace sync endpoints (ARCHITECTURE §15.2).

    GET  /v2/courses/{ch}/assignments/{aid}/workspace[?student=]   manifest (rev, order, cell hashes)
    POST /v2/courses/{ch}/assignments/{aid}/workspace              apply a WorkspaceSync -> {rev}

A tutor message can carry the same sync object (``workspace``), so a turn
needs one request.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from v2 import schedule, workspace
from v2.authz import CourseAccess, Principal, current_principal, get_store, require_course_role
from v2.schemas import WorkspaceSync
from v2.store import Store, norm_email

router = APIRouter(prefix="/courses/{course_handle}/assignments/{assignment_id}/workspace",
                   tags=["v2 workspace"])
_STAFF = ("ta", "instructor")


async def _check_assignment(store: Store, ch: str, aid: str, staff: bool) -> None:
    doc = await store.get_assignment_cached(ch, aid)
    if doc is None or (not staff and doc.get("status") not in ("published", "closed")):
        raise HTTPException(404, f"Assignment '{aid}' not found.")
    schedule.check_open(doc, staff)


def manifest(ws: dict) -> dict:
    return {"rev": ws["rev"], "order": ws["order"],
            "cells": {cid: {k: m.get(k) for k in ("item_id", "role", "sha256", "origin")}
                      for cid, m in ws["cells"].items()},
            "delivered": ws.get("delivered", []), "assignment_version": ws.get("assignment_version")}


@router.get("")
async def get_workspace(course_handle: str, assignment_id: str, student: str | None = None,
                        access: CourseAccess = Depends(require_course_role("student")),
                        principal: Principal = Depends(current_principal),
                        store: Store = Depends(get_store)):
    staff = access.role in _STAFF
    if student and norm_email(student) != principal.email and not staff:
        raise HTTPException(403, "You can only see your own workspace.")
    await _check_assignment(store, course_handle, assignment_id, staff)
    ws = await workspace.load(store, course_handle, assignment_id, student or principal.email)
    return manifest(ws)


@router.post("")
async def sync_workspace(course_handle: str, assignment_id: str, body: WorkspaceSync,
                         access: CourseAccess = Depends(require_course_role("student")),
                         principal: Principal = Depends(current_principal),
                         store: Store = Depends(get_store)):
    await _check_assignment(store, course_handle, assignment_id, access.role in _STAFF)
    ws = await workspace.load(store, course_handle, assignment_id, principal.email)
    ws = await workspace.apply_sync(store, course_handle, assignment_id, principal.email, ws, body)
    return {"rev": ws["rev"]}
