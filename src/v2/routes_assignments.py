"""Assignments: upload an instructor notebook in any supported format.

The notebook is parsed with ``aita_format`` and stored normalised at
``courses/{ch}/assignments/{aid}``. It is also mirrored into the v1 rubric
location (``Notebooks/{aid}``) and the v1 cache, so v1 /assist and /eval keep
working for it. Students only ever see the redacted view (no solutions,
rubrics or tests).

Images in the instructor notebook move to the course's blob store at upload
(ARCHITECTURE §15.3): the stored student notebook holds references, and
``GET .../notebook`` puts the bytes back unless the client asks for
references (``?inline=false``) and fetches blobs itself.
"""

from __future__ import annotations

import asyncio
import hashlib
import json

from aita_format import Assignment, FormatError, extract_media, inline_media, media_refs, read_assignment, release, trim_notebook
from aita_format import items as fmt_items
from fastapi import APIRouter, Depends, HTTPException, Request

from platform_config import get as cfg
from v2 import bridge, environment, org_policy, processor, schedule
from v2.authz import CourseAccess, Principal, current_principal, get_store, require_course_role, resolve_course_access
from v2.blobstore import BlobStorage, get_blob_storage
from v2.device_auth import public_base
from v2.lti import ags
from v2.lti.services import PlatformServices, get_platform_services
from v2.routes_blobs import USABLE, blob_path, limits_for
from v2.routes_submissions import _summary as sub_summary
from v2.schemas import AssignmentUpdate, AssignmentUpload, ExtensionSet
from v2.store import Store, norm_email, utcnow

router = APIRouter(prefix="/courses/{course_handle}/assignments", tags=["v2 assignments"])

_STAFF = ("ta", "instructor")
_VISIBLE = ("published", "closed")  # what students see
_SETTINGS = ("kind", "tutor", "open_at", "due_at", "late_policy", "extensions")
_DATES = ("open_at", "due_at")


def _summary(doc: dict) -> dict:
    a = doc["assignment"]
    return {
        "assignment_id": doc["assignment_id"], "title": doc.get("title", ""), "format": a["format"],
        "status": doc.get("status", "draft"), "allow_agents": doc.get("allow_agents", False),
        "total_points": a.get("total_points", 0), "num_questions": len(a.get("questions", [])),
        "version": doc.get("version", 1), "updated_at": doc.get("updated_at"),
        **schedule.view(doc),
    }


def _project_parts(doc: dict) -> dict:
    return {"parts": (doc.get("project") or {}).get("parts") or []} if schedule.is_project(doc) else {}


def _student_view(doc: dict) -> dict:
    a = doc["assignment"]
    return {
        **_summary(doc), **_project_parts(doc),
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


async def _publish_media(store: Store, storage: BlobStorage, ch: str, found: dict, email: str) -> None:
    """Store instructor images as public blobs of the course (deduplicated by hash)."""
    if not found:
        return
    course = await store.get_course_cached(ch) or {}
    metas = await store.get_blobs(ch, list(found))
    new = [m for sha, m in found.items() if (metas.get(sha) or {}).get("status") not in USABLE]
    limits = await limits_for(store, course)
    if sum(len(m.data) for m in new) > int(limits.course_storage_gb * 1024 ** 3) - int(course.get("storage_bytes") or 0):
        raise HTTPException(413, "The course's media storage is full; ask the platform operator.")
    for m in new:
        await storage.put(blob_path(course, ch, m.sha256), m.data, m.mime)
        meta = {"sha256": m.sha256, "kind": "image", "content_type": m.mime, "name": "", "size": len(m.data),
                "status": "uploaded", "uploaders": [email], "public": True, "info": {},
                "created_at": utcnow(), "created_by": email, "uploaded_at": utcnow()}
        await store.put_blob(ch, m.sha256, meta)
        await processor.process(store, storage, course, ch, meta, limits, data=m.data)
    if new:
        await store.add_course_storage(ch, sum(len(m.data) for m in new))
    for sha, meta in metas.items():
        if meta.get("status") in USABLE and not meta.get("public"):
            await store.update_blob(ch, sha, {"public": True})


@router.post("", status_code=201)
async def upload_assignment(course_handle: str, body: AssignmentUpload,
                            _: CourseAccess = Depends(require_course_role("instructor")),
                            principal: Principal = Depends(current_principal),
                            store: Store = Depends(get_store),
                            storage: BlobStorage = Depends(get_blob_storage)):
    if body.allow_agents:
        await org_policy.check_agents_allowed(store, course_handle)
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
    # The student notebook keeps instructor images (as blob references).
    max_img = int(cfg().blobs.publish_max_image_mb * 1024 * 1024 * 4 / 3)  # base64 length
    with_images = trim_notebook(body.notebook, max_image_bytes=max_img, max_images=10_000)
    (with_images.get("metadata") or {}).pop("aita_author", None)   # the instructor's own link to the course
    try:
        student_nb, segs = release(with_images, assignment)
        student_nb, found = extract_media(student_nb)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(422, f"Could not build the student notebook: {type(e).__name__}: {e}") from None
    if len(json.dumps(student_nb, default=str).encode()) > cfg().storage.max_release_bytes:
        raise HTTPException(413, "The student notebook is too large to store. Clear large cell outputs and retry.")
    await _publish_media(store, storage, course_handle, found, principal.email)
    media: dict[str, list[str]] = {}
    for i, ref in media_refs(student_nb):
        media.setdefault(segs[i].item_id, []).append(ref["sha256"])

    existing = await store.get_assignment(course_handle, body.assignment_id)
    if existing is not None and schedule.is_project(existing):
        raise HTTPException(409, f"'{body.assignment_id}' is a project. Choose another id for the notebook.")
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
    # LMS grade columns, the kind, dates and extensions survive a re-upload.
    for k in ("lti_lineitems", *_SETTINGS):
        if (existing or {}).get(k) is not None:
            doc[k] = existing[k]
    if existing is None and body.kind:
        doc["kind"] = body.kind
    await store.put_assignment(course_handle, body.assignment_id, doc)
    blanks = {c["metadata"]["aita"]["cell_id"]: c["metadata"]["aita"].get("blank_sha256")
              for c in student_nb["cells"]}
    await store.put_release(course_handle, body.assignment_id, {
        "version": doc["version"], "format": assignment.format, "notebook": student_nb,
        "items": fmt_items.items(segs),
        "cells": [{"cell_id": sg.cell_id, "item_id": sg.item_id, "role": sg.role, "sha256": sg.sha256,
                   "blank_sha256": blanks.get(sg.cell_id)} for sg in segs],
        "media": media,
        "created_at": now,
    })

    v1 = bridge.v1_rubric(assignment, active=status == "published")
    await store.put_v1_notebook(course_handle, body.assignment_id, {**v1, "last_updated": now})
    bridge.cache_notebook(course_handle, body.assignment_id, v1)

    return {**_summary(doc), "warnings": _warnings(assignment),
            "questions": [{"id": q.id, "points": q.points, "kind": q.kind} for q in assignment.questions],
            "items": fmt_items.items(segs), "media": media}


@router.get("")
async def list_assignments(course_handle: str, access: CourseAccess = Depends(require_course_role("student")),
                           principal: Principal = Depends(current_principal),
                           store: Store = Depends(get_store)):
    docs = await store.list_assignments(course_handle)
    rows = sorted((_summary(d) for d in docs), key=lambda s: s["assignment_id"])
    if access.role in _STAFF:
        return {"assignments": rows}
    # Students see published and closed assignments (closed ones keep their
    # grades), each with their own submission, if any.
    rows = [r for r in rows if r["status"] in _VISIBLE]
    subs = await asyncio.gather(*(store.get_submission(course_handle, r["assignment_id"], principal.email)
                                  for r in rows))
    by_id = {d["assignment_id"]: d for d in docs}
    return {"assignments": [{**r, "my_due_at": schedule.due_for(by_id[r["assignment_id"]], principal.email),
                             "my_submission": sub_summary(s, staff=False) if s else None}
                            for r, s in zip(rows, subs, strict=True)]}


@router.get("/{assignment_id}")
async def get_assignment(course_handle: str, assignment_id: str,
                         access: CourseAccess = Depends(require_course_role("student")),
                         principal: Principal = Depends(current_principal),
                         store: Store = Depends(get_store)):
    doc = await store.get_assignment(course_handle, assignment_id)
    if doc is None or (access.role not in _STAFF and doc.get("status") not in _VISIBLE):
        raise HTTPException(404, f"Assignment '{assignment_id}' not found.")
    if access.role in _STAFF:
        return {**_summary(doc), **_project_parts(doc), "assignment": doc["assignment"],
                "extensions": _extensions(doc), "your_role": access.role}
    schedule.check_open(doc, staff=False)
    return {**_student_view(doc), "my_due_at": schedule.due_for(doc, principal.email), "your_role": access.role}


@router.get("/{assignment_id}/notebook")
async def student_notebook(course_handle: str, assignment_id: str, request: Request, inline: bool = True,
                           access: CourseAccess = Depends(require_course_role("student")),
                           store: Store = Depends(get_store),
                           storage: BlobStorage = Depends(get_blob_storage)):
    """The stamped student notebook (ARCHITECTURE §15.2): solutions blanked,
    every cell tagged with ``metadata.aita = {item_id, role, cell_id}``.

    Images are inline by default; ``inline=false`` keeps the blob references
    (``application/vnd.aita.blob+json``) for clients that fetch and cache blobs."""
    doc = await store.get_assignment(course_handle, assignment_id)
    if doc is None or (access.role not in _STAFF and doc.get("status") not in _VISIBLE):
        raise HTTPException(404, f"Assignment '{assignment_id}' not found.")
    if schedule.is_project(doc):
        raise HTTPException(404, "A project has no notebook.")
    schedule.check_open(doc, staff=access.role in _STAFF)
    rel = await store.get_release(course_handle, assignment_id)
    if rel is None:
        raise HTTPException(404, "This assignment was uploaded before stamped notebooks existed; re-upload it.")
    nb = rel["notebook"]
    course = await store.get_course(course_handle) or {}
    shas = sorted({ref["sha256"] for _, ref in media_refs(nb)})
    if inline and shas:
        data = await asyncio.gather(*(storage.read(blob_path(course, course_handle, s)) for s in shas))
        found = dict(zip(shas, data, strict=True))
        nb = inline_media(nb, found.get)
    nb = environment.apply(nb, course.get("environment"))
    nb.setdefault("metadata", {}).setdefault("aita", {}).update(
        {"server": public_base(request), "course_handle": course_handle, "assignment_id": assignment_id,
         "version": rel.get("version")})
    return nb


@router.patch("/{assignment_id}")
async def update_assignment(course_handle: str, assignment_id: str, body: AssignmentUpdate,
                            _: CourseAccess = Depends(require_course_role("instructor")),
                            store: Store = Depends(get_store),
                            services: PlatformServices = Depends(get_platform_services)):
    doc = await store.get_assignment(course_handle, assignment_id)
    if doc is None:
        raise HTTPException(404, f"Assignment '{assignment_id}' not found.")
    sent = body.model_dump(exclude_unset=True)
    # Null means "none" only for the dates and the tutor; elsewhere it is ignored.
    fields = {k: v for k, v in sent.items() if v is not None or k in (*_DATES, "tutor")}
    if not fields:
        raise HTTPException(400, "Nothing to update.")
    if fields.get("allow_agents"):
        await org_policy.check_agents_allowed(store, course_handle)
    if "kind" in fields and (fields["kind"] == "project") != schedule.is_project(doc):
        raise HTTPException(422, "A project can't become a notebook assignment, or the other way round.")
    if "kind" in fields and "tutor" not in fields:
        fields["tutor"] = None            # the tutor follows the new kind
    merged = {**doc, **fields}
    o, d = schedule.open_at(merged), schedule.aware(merged.get("due_at"))
    if o and d and d <= o:
        raise HTTPException(422, "The due date must be after the open date.")
    fields["updated_at"] = utcnow()
    await store.update_assignment(course_handle, assignment_id, fields)
    if "status" in fields and not schedule.is_project(doc):    # v1 knows only notebooks
        active = fields["status"] == "published"
        v1 = bridge.v1_rubric(Assignment.from_dict(doc["assignment"]), active=active)
        await store.put_v1_notebook(course_handle, assignment_id, {**v1, "last_updated": fields["updated_at"]})
        bridge.cache_notebook(course_handle, assignment_id, v1)
    out = _summary(await store.get_assignment(course_handle, assignment_id))
    if any(k in fields for k in _DATES) and doc.get("lti_lineitems"):
        try:   # the LMS grade column carries the dates; a failure there never undoes the change
            out["lms"] = await ags.sync_lineitem_dates(store, services, course_handle, assignment_id)
        except Exception as e:  # noqa: BLE001
            out["lms"] = {"error": f"{type(e).__name__}: {e}"[:300]}
    return out


def _extensions(doc: dict) -> list[dict]:
    return sorted(({"email": e, "due_at": schedule.aware(t)} for e, t in (doc.get("extensions") or {}).items()),
                  key=lambda x: x["email"])


@router.put("/{assignment_id}/extensions/{email}")
async def set_extension(course_handle: str, assignment_id: str, email: str, body: ExtensionSet,
                        _: CourseAccess = Depends(require_course_role("instructor")),
                        store: Store = Depends(get_store)):
    """A per-student due date; it replaces the assignment's for that student."""
    doc = await store.get_assignment(course_handle, assignment_id)
    if doc is None:
        raise HTTPException(404, f"Assignment '{assignment_id}' not found.")
    email = norm_email(email)
    course = await store.get_course(course_handle) or {}
    if not (await resolve_course_access(store, email, course_handle, course)).active:
        raise HTTPException(404, f"{email} is not an active member of this course.")
    ext = {**(doc.get("extensions") or {}), email: body.due_at}
    await store.update_assignment(course_handle, assignment_id, {"extensions": ext, "updated_at": utcnow()})
    return {"extensions": _extensions({"extensions": ext})}


@router.delete("/{assignment_id}/extensions/{email}")
async def delete_extension(course_handle: str, assignment_id: str, email: str,
                           _: CourseAccess = Depends(require_course_role("instructor")),
                           store: Store = Depends(get_store)):
    doc = await store.get_assignment(course_handle, assignment_id)
    if doc is None:
        raise HTTPException(404, f"Assignment '{assignment_id}' not found.")
    ext = dict(doc.get("extensions") or {})
    if ext.pop(norm_email(email), None) is None:
        raise HTTPException(404, f"{email} has no extension.")
    await store.update_assignment(course_handle, assignment_id, {"extensions": ext, "updated_at": utcnow()})
    return {"extensions": _extensions({"extensions": ext})}
