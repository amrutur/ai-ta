"""Assignments: upload an instructor notebook in any supported format.

The notebook is parsed with ``aita_format`` and stored normalised at
``courses/{ch}/assignments/{aid}``. It is also mirrored into the v1 rubric
location (``Notebooks/{aid}``) and the v1 cache, so v1 /assist and /eval keep
working for it. Students only ever see the redacted view (no solutions,
rubrics or tests).
"""

from __future__ import annotations

import hashlib
import json

from aita_format import Assignment, FormatError, read_assignment, release, trim_notebook
from aita_format import items as fmt_items
from fastapi import APIRouter, Depends, HTTPException

from platform_config import get as cfg
from v2 import bridge
from v2.authz import CourseAccess, Principal, current_principal, get_store, require_course_role
from v2.schemas import AssignmentUpdate, AssignmentUpload
from v2.store import Store, utcnow

router = APIRouter(prefix="/courses/{course_handle}/assignments", tags=["v2 assignments"])

_STAFF = ("ta", "instructor")


def _summary(doc: dict) -> dict:
    a = doc["assignment"]
    return {
        "assignment_id": doc["assignment_id"], "title": doc.get("title", ""), "format": a["format"],
        "status": doc.get("status", "draft"), "allow_agents": doc.get("allow_agents", False),
        "total_points": a.get("total_points", 0), "num_questions": len(a.get("questions", [])),
        "version": doc.get("version", 1), "updated_at": doc.get("updated_at"),
    }


def _student_view(doc: dict) -> dict:
    a = doc["assignment"]
    return {
        **_summary(doc),
        "preamble": a.get("preamble", ""),
        "questions": [
            {k: q.get(k) for k in ("id", "points", "prompt", "context", "kind", "objectives")}
            for q in a.get("questions", [])
        ],
    }


def _warnings(a: Assignment) -> list[str]:
    out = []
    for q in a.questions:
        if q.points <= 0:
            out.append(f"Question {q.id} has no points.")
        if not q.response.strip() and not q.tests:
            out.append(f"Question {q.id} has no model answer / rubric; the tutor and grader will rely on the prompt only.")
    return out


@router.post("", status_code=201)
async def upload_assignment(course_handle: str, body: AssignmentUpload,
                            _: CourseAccess = Depends(require_course_role("instructor")),
                            principal: Principal = Depends(current_principal),
                            store: Store = Depends(get_store)):
    nb = trim_notebook(body.notebook, max_image_bytes=0)  # images are not stored in the rubric
    try:
        assignment = read_assignment(nb, format=body.format)
    except FormatError as e:
        raise HTTPException(422, str(e)) from None
    except Exception as e:  # malformed notebook JSON / YAML
        raise HTTPException(422, f"Could not read the notebook: {type(e).__name__}: {e}") from None

    a_dict = assignment.to_dict()
    # Firestore documents are limited to 1 MiB (storage.max_assignment_bytes keeps headroom).
    if len(json.dumps(a_dict, default=str).encode()) > cfg().storage.max_assignment_bytes:
        raise HTTPException(413, "The assignment is too large to store. Clear large cell outputs and retry.")
    try:
        student_nb, segs = release(nb, assignment)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(422, f"Could not build the student notebook: {type(e).__name__}: {e}") from None
    if len(json.dumps(student_nb, default=str).encode()) > cfg().storage.max_release_bytes:
        raise HTTPException(413, "The student notebook is too large to store. Clear large cell outputs and retry.")

    existing = await store.get_assignment(course_handle, body.assignment_id)
    now = utcnow()
    status = "published" if body.publish else (existing or {}).get("status", "draft")
    doc = {
        "assignment_id": body.assignment_id,
        "title": body.title or assignment.title or body.assignment_id,
        "assignment": a_dict,
        "status": status,
        "allow_agents": body.allow_agents,
        "version": (existing or {}).get("version", 0) + 1,
        "source_sha256": hashlib.sha256(json.dumps(body.notebook, sort_keys=True).encode()).hexdigest(),
        "created_at": (existing or {}).get("created_at", now),
        "created_by": (existing or {}).get("created_by", principal.email),
        "updated_at": now, "updated_by": principal.email,
    }
    await store.put_assignment(course_handle, body.assignment_id, doc)
    blanks = {c["metadata"]["aita"]["cell_id"]: c["metadata"]["aita"].get("blank_sha256")
              for c in student_nb["cells"]}
    await store.put_release(course_handle, body.assignment_id, {
        "version": doc["version"], "format": assignment.format, "notebook": student_nb,
        "items": fmt_items.items(segs),
        "cells": [{"cell_id": sg.cell_id, "item_id": sg.item_id, "role": sg.role, "sha256": sg.sha256,
                   "blank_sha256": blanks.get(sg.cell_id)} for sg in segs],
        "created_at": now,
    })

    v1 = bridge.v1_rubric(assignment, active=status == "published")
    await store.put_v1_notebook(course_handle, body.assignment_id, {**v1, "last_updated": now})
    bridge.cache_notebook(course_handle, body.assignment_id, v1)

    return {**_summary(doc), "warnings": _warnings(assignment),
            "questions": [{"id": q.id, "points": q.points, "kind": q.kind} for q in assignment.questions],
            "items": fmt_items.items(segs)}


@router.get("")
async def list_assignments(course_handle: str, access: CourseAccess = Depends(require_course_role("student")),
                           store: Store = Depends(get_store)):
    docs = await store.list_assignments(course_handle)
    if access.role not in _STAFF:
        docs = [d for d in docs if d.get("status") == "published"]
    return {"assignments": sorted((_summary(d) for d in docs), key=lambda s: s["assignment_id"])}


@router.get("/{assignment_id}")
async def get_assignment(course_handle: str, assignment_id: str,
                         access: CourseAccess = Depends(require_course_role("student")),
                         store: Store = Depends(get_store)):
    doc = await store.get_assignment(course_handle, assignment_id)
    if doc is None or (access.role not in _STAFF and doc.get("status") != "published"):
        raise HTTPException(404, f"Assignment '{assignment_id}' not found.")
    if access.role in _STAFF:
        return {**_summary(doc), "assignment": doc["assignment"]}
    return _student_view(doc)


@router.get("/{assignment_id}/notebook")
async def student_notebook(course_handle: str, assignment_id: str,
                           access: CourseAccess = Depends(require_course_role("student")),
                           store: Store = Depends(get_store)):
    """The stamped student notebook (ARCHITECTURE §15.2): solutions blanked,
    every cell tagged with ``metadata.aita = {item_id, role, cell_id}``."""
    doc = await store.get_assignment(course_handle, assignment_id)
    if doc is None or (access.role not in _STAFF and doc.get("status") not in ("published", "closed")):
        raise HTTPException(404, f"Assignment '{assignment_id}' not found.")
    rel = await store.get_release(course_handle, assignment_id)
    if rel is None:
        raise HTTPException(404, "This assignment was uploaded before stamped notebooks existed; re-upload it.")
    nb = rel["notebook"]
    nb.setdefault("metadata", {}).setdefault("aita", {}).update(
        {"course_handle": course_handle, "assignment_id": assignment_id, "version": rel.get("version")})
    return nb


@router.patch("/{assignment_id}")
async def update_assignment(course_handle: str, assignment_id: str, body: AssignmentUpdate,
                            _: CourseAccess = Depends(require_course_role("instructor")),
                            store: Store = Depends(get_store)):
    doc = await store.get_assignment(course_handle, assignment_id)
    if doc is None:
        raise HTTPException(404, f"Assignment '{assignment_id}' not found.")
    fields = body.model_dump(exclude_none=True)
    if not fields:
        raise HTTPException(400, "Nothing to update.")
    fields["updated_at"] = utcnow()
    await store.update_assignment(course_handle, assignment_id, fields)
    if "status" in fields:
        active = fields["status"] == "published"
        v1 = bridge.v1_rubric(Assignment.from_dict(doc["assignment"]), active=active)
        await store.put_v1_notebook(course_handle, assignment_id, {**v1, "last_updated": fields["updated_at"]})
        bridge.cache_notebook(course_handle, assignment_id, v1)
    return _summary(await store.get_assignment(course_handle, assignment_id))
