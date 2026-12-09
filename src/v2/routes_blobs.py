"""Content-addressed blob store endpoints (ARCHITECTURE §15.3).

    POST /v2/courses/{ch}/blobs:check                  which files the server lacks -> signed upload URLs
    POST /v2/courses/{ch}/blobs/{sha256}/complete      verify an upload, move it into place, process it
    POST /v2/courses/{ch}/blobs/{sha256}/process       re-run the media processor (staff)
    GET  /v2/courses/{ch}/blobs/{sha256}               metadata and a short-lived download URL
    GET  /v2/courses/{ch}/media-limits                 effective limits and storage used
    PUT  /v2/courses/{ch}/media-limits                 per-course override (platform admin only)

Blob metadata lives at ``courses/{ch}/blobs/{sha256}``:
``{sha256, kind, content_type, name, size, status, uploaders, public, info}``.
``status`` is ``pending`` until an upload is verified, then ``uploaded``;
the media processor (``v2.processor``) then marks it ``ready`` with
model-ready derivatives, or ``failed`` with the reason (the blob stays stored).

A student may read a blob they uploaded (or proved they hold by checking
its hash) and instructor media published with an assignment; staff may
read every blob of the course.
"""

from __future__ import annotations

import secrets

from fastapi import APIRouter, Depends, HTTPException

from platform_config import get as cfg
from v2 import avinfo, processor, usage
from v2.authz import CourseAccess, Principal, current_principal, get_store, require_course_role, require_platform_admin
from v2.blobstore import BlobStorage, get_blob_storage
from v2.media import MediaError, check_content, check_size, classify, effective_limits
from v2.schemas import BlobCheck, BlobComplete, MediaLimitsSet
from v2.store import Store, utcnow

router = APIRouter(prefix="/courses/{course_handle}", tags=["v2 blobs"])
_STAFF = ("ta", "instructor")
USABLE = ("uploaded", "ready", "failed")  # verified and stored (processing state aside)
blob_path = processor.blob_path


def pending_path(course: dict, ch: str, sha: str, upload_id: str) -> str:
    return f"_pending/{usage.org_key(course)}/{ch}/{sha}/{upload_id}"


def can_read(meta: dict | None, email: str, staff: bool) -> bool:
    if not meta or meta.get("status") not in USABLE:
        return False
    return staff or bool(meta.get("public")) or email in (meta.get("uploaders") or [])


def public_meta(meta: dict) -> dict:
    return {k: meta.get(k) for k in ("sha256", "kind", "content_type", "name", "size", "status", "info", "error")}


async def _course(store: Store, ch: str) -> dict:
    course = await store.get_course_cached(ch)
    if course is None:
        raise HTTPException(404, f"Course '{ch}' not found.")
    return course


async def limits_for(store: Store, course: dict):
    org = await store.get_org_cached(course["org_id"]) if course.get("org_id") else None
    return effective_limits(await store.get_platform_config_cached(), course, org)


def _storage_left(course: dict, limits) -> int:
    return int(limits.course_storage_gb * 1024 ** 3) - int(course.get("storage_bytes") or 0)


async def _add_uploader(store: Store, ch: str, meta: dict, email: str) -> None:
    if email not in (meta.get("uploaders") or []):
        await store.update_blob(ch, meta["sha256"], {"uploaders": [*(meta.get("uploaders") or []), email]})


@router.post("/blobs:check")
async def check_blobs(course_handle: str, body: BlobCheck,
                      _: CourseAccess = Depends(require_course_role("student")),
                      principal: Principal = Depends(current_principal),
                      store: Store = Depends(get_store),
                      storage: BlobStorage = Depends(get_blob_storage)):
    """For each file: ``present`` (nothing to upload), ``upload`` (with a
    signed URL and an ``upload_id`` for ``/complete``) or ``rejected``."""
    bc = cfg().blobs
    if len(body.files) > bc.max_files_per_check:
        raise HTTPException(422, f"At most {bc.max_files_per_check} files per request.")
    course = await _course(store, course_handle)
    limits = await limits_for(store, course)
    left = _storage_left(course, limits)
    metas = await store.get_blobs(course_handle, list(dict.fromkeys(f.sha256 for f in body.files)))
    out = []
    for f in body.files:
        meta = metas.get(f.sha256)
        if meta and meta.get("status") in USABLE:
            await _add_uploader(store, course_handle, meta, principal.email)
            meta.setdefault("uploaders", []).append(principal.email)
            out.append({"sha256": f.sha256, "status": "present", "kind": meta.get("kind")})
            continue
        try:
            kind, ctype = classify(f.content_type, f.name, limits)
            check_size(kind, f.size, limits)
            if f.size > left:
                raise MediaError(413, "The course's media storage is full; ask the platform operator.")
        except MediaError as e:
            out.append({"sha256": f.sha256, "status": "rejected", "code": e.status, "error": str(e)})
            continue
        upload_id = secrets.token_urlsafe(16)
        if meta is None:
            await store.put_blob(course_handle, f.sha256, {
                "sha256": f.sha256, "kind": kind, "content_type": ctype, "name": f.name[:255],
                "size": f.size, "status": "pending", "uploaders": [], "public": False,
                "created_at": utcnow(), "created_by": principal.email,
            })
        url = await storage.upload_url(pending_path(course, course_handle, f.sha256, upload_id), ctype,
                                       bc.upload_url_ttl_s)
        out.append({"sha256": f.sha256, "status": "upload", "kind": kind, "upload_id": upload_id,
                    "upload": url})
    return {"files": out}


@router.post("/blobs/{sha256}/complete")
async def complete_upload(course_handle: str, sha256: str, body: BlobComplete,
                          _: CourseAccess = Depends(require_course_role("student")),
                          principal: Principal = Depends(current_principal),
                          store: Store = Depends(get_store),
                          storage: BlobStorage = Depends(get_blob_storage)):
    """Verify a direct upload (size, type, sha256) and move it into place."""
    sha = sha256.lower()
    course = await _course(store, course_handle)
    meta = await store.get_blob(course_handle, sha)
    if meta is None:
        raise HTTPException(404, "Unknown blob; call blobs:check first.")
    if meta.get("status") in USABLE:
        await _add_uploader(store, course_handle, meta, principal.email)
        return public_meta(meta)
    pending = pending_path(course, course_handle, sha, body.upload_id)
    st = await storage.stat(pending)
    if st is None:
        raise HTTPException(409, "No upload found; PUT the file to the URL from blobs:check first.")
    limits = await limits_for(store, course)
    try:
        check_size(meta["kind"], st["size"], limits)
        if st["size"] > _storage_left(course, limits):
            raise MediaError(413, "The course's media storage is full; ask the platform operator.")
        head = await storage.read(pending, cfg().blobs.sniff_bytes) or b""
        info = check_content(meta["kind"], meta["content_type"], meta.get("name", ""), head, limits)
        if await storage.sha256(pending) != sha:
            raise MediaError(422, "The uploaded bytes do not match the sha256 they were checked under.")
        if meta["kind"] in ("video", "audio"):
            info.update(await _check_duration(storage, pending, meta, st["size"], limits))
    except MediaError as e:
        await storage.delete(pending)
        raise HTTPException(e.status, str(e)) from None
    await storage.copy(pending, blob_path(course, course_handle, sha))
    await storage.delete(pending)
    fields = {"status": "uploaded", "size": st["size"], "info": info, "uploaded_at": utcnow(),
              "uploaders": [*(meta.get("uploaders") or []), principal.email]}
    await store.update_blob(course_handle, sha, fields)
    await store.add_course_storage(course_handle, st["size"])
    meta = {**meta, **fields}
    meta.update(await processor.process(store, storage, course, course_handle, meta, limits))
    return public_meta(meta)


async def _check_duration(storage: BlobStorage, path: str, meta: dict, size: int, limits) -> dict:
    """Duration from the container header. Long video is clipped for the
    model; long audio cannot be, so it is refused."""
    async def read(start: int, length: int) -> bytes:
        return await storage.read(path, length, start) or b""
    seconds = await avinfo.duration(meta["content_type"], read, size)
    lim = getattr(limits, meta["kind"])
    if meta["kind"] == "audio" and lim.max_seconds:
        if seconds is None:
            raise MediaError(415, "Could not read the audio's duration from its header.")
        if seconds > lim.max_seconds:
            raise MediaError(413, f"The audio is {seconds:.0f} s long; the limit is {lim.max_seconds:g} s.")
    return {"duration_s": round(seconds, 3)} if seconds is not None else {}


@router.post("/blobs/{sha256}/process")
async def reprocess(course_handle: str, sha256: str,
                    _: CourseAccess = Depends(require_course_role("ta")),
                    store: Store = Depends(get_store),
                    storage: BlobStorage = Depends(get_blob_storage)):
    """Re-run the media processor, e.g. after a failure or a change of limits."""
    meta = await store.get_blob(course_handle, sha256.lower())
    if meta is None or meta.get("status") not in USABLE:
        raise HTTPException(404, "Blob not found.")
    course = await _course(store, course_handle)
    meta.update(await processor.process(store, storage, course, course_handle, meta,
                                        await limits_for(store, course)))
    return public_meta(meta)


@router.get("/blobs/{sha256}")
async def get_blob(course_handle: str, sha256: str,
                   access: CourseAccess = Depends(require_course_role("student")),
                   principal: Principal = Depends(current_principal),
                   store: Store = Depends(get_store),
                   storage: BlobStorage = Depends(get_blob_storage)):
    sha = sha256.lower()
    meta = await store.get_blob(course_handle, sha)
    if not can_read(meta, principal.email, access.role in _STAFF):
        raise HTTPException(404, "Blob not found.")
    course = await _course(store, course_handle)
    ttl = cfg().blobs.download_url_ttl_s
    url = await storage.download_url(blob_path(course, course_handle, sha), ttl, meta.get("name") or None)
    derived = meta.get("derived") or {}
    files = {m["name"]: m["path"] for m in derived.get("model") or []}
    if derived.get("canonical"):
        files["canonical.ply"] = derived["canonical"]
    return {**public_meta(meta), "download_url": url, "summary": derived.get("summary"),
            "derived": {n: await storage.download_url(p, ttl, n) for n, p in files.items()}}


@router.get("/media-limits")
async def get_media_limits(course_handle: str, _: CourseAccess = Depends(require_course_role("student")),
                           store: Store = Depends(get_store)):
    course = await _course(store, course_handle)
    limits = await limits_for(store, course)
    return {"limits": limits.model_dump(), "storage_bytes": int(course.get("storage_bytes") or 0),
            "override": course.get("media_limits")}


@router.put("/media-limits")
async def set_media_limits(course_handle: str, body: MediaLimitsSet,
                           _: Principal = Depends(require_platform_admin),
                           store: Store = Depends(get_store)):
    """Set (deep-merged over the platform defaults) or clear (null) a course's media limits."""
    course = await _course(store, course_handle)
    media_limits = body.media_limits
    try:
        limits = await limits_for(store, {**course, "media_limits": media_limits})
    except ValueError as e:
        raise HTTPException(422, f"Invalid media limits: {e}") from None
    await store.update_course(course_handle, {"media_limits": media_limits})
    return {"limits": limits.model_dump(), "override": media_limits,
            "storage_bytes": int(course.get("storage_bytes") or 0)}
