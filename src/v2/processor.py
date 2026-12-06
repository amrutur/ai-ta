"""Media processor: model-ready forms of blobs (ARCHITECTURE §15.3, phase 4b step 4).

Runs when an upload is verified (``/complete``), at publish for instructor
images, and again on demand (``POST .../blobs/{sha}/process``). Results go to
``{org}/{course}/derived/{sha256}/...`` and the blob's metadata
(``status: ready``, ``derived``); a failure leaves the blob stored with
``status: failed`` and the reason, and the model is told it cannot be shown.

Per kind:

* image: resized to ``model_max_px`` (longest side) when larger, and
  converted to PNG when Gemini cannot read the type (GIF);
* video: nothing to compute; the model reads the original with
  ``video_metadata`` (``fps``; ``end_offset`` clips to ``max_seconds``) at
  ``model_resolution``. The duration was read from the header at upload;
* audio: nothing to compute (longer than ``max_seconds`` is refused at upload);
* lidar: converted to canonical binary PLY; rendered views and a text summary
  go to the model.

The processor is a plain function so a Cloud Run job or queue worker can
call it later without the API in front.
"""

from __future__ import annotations

import asyncio
import io
import logging

from platform_config import MediaLimits
from platform_config import get as cfg
from v2 import pointcloud, usage
from v2.blobstore import BlobStorage
from v2.store import Store, utcnow

VERSION = 1
MODEL_IMAGE_TYPES = ("image/png", "image/jpeg", "image/webp")


def blob_path(course: dict, ch: str, sha: str) -> str:
    return f"{usage.org_key(course)}/{ch}/blobs/{sha}"


def derived_path(course: dict, ch: str, sha: str, name: str) -> str:
    return f"{usage.org_key(course)}/{ch}/derived/{sha}/{name}"


# ---------------------------------------------------------------------------
# Per-kind work (CPU-bound parts run in a thread)
# ---------------------------------------------------------------------------

def _image(data: bytes, mime: str, max_px: int | None) -> tuple[bytes | None, str, dict]:
    """``(new bytes or None to use the original, mime, info)``."""
    from PIL import Image, ImageOps
    with Image.open(io.BytesIO(data)) as im:
        im.load()
        info = {"width": im.width, "height": im.height}
        too_big = bool(max_px) and max(im.size) > max_px
        if mime in MODEL_IMAGE_TYPES and not too_big:
            return None, mime, info
        im = ImageOps.exif_transpose(im)
        if too_big:
            im.thumbnail((max_px, max_px))
        has_alpha = im.mode in ("RGBA", "LA", "P") and (im.mode != "P" or "transparency" in im.info)
        buf = io.BytesIO()
        if has_alpha or mime == "image/png" or mime == "image/gif":
            im.convert("RGBA" if has_alpha else "RGB").save(buf, "PNG", optimize=True)
            out_mime = "image/png"
        else:
            im.convert("RGB").save(buf, "JPEG", quality=88)
            out_mime = "image/jpeg"
        info.update(model_width=im.width, model_height=im.height)
        return buf.getvalue(), out_mime, info


def _lidar(data: bytes, ext: str, name: str, max_points: int | None, view_px: int):
    pc = pointcloud.read_any(ext, data)
    if max_points and len(pc) > max_points:
        raise pointcloud.PointCloudError(f"The point cloud has {len(pc):,} points; the limit is {max_points:,}.")
    ply = pointcloud.write_ply(pc)
    views = pointcloud.render_views(pc, view_px)
    info = {"points": len(pc), "fields": list(pc.fields), "offset": list(pc.offset), **pc.meta}
    return ply, views, pointcloud.summary(pc, name), info


async def process(store: Store, storage: BlobStorage, course: dict, ch: str, meta: dict, limits: MediaLimits,
                  data: bytes | None = None) -> dict:
    """Process one blob; returns the metadata fields written."""
    sha, kind = meta["sha256"], meta["kind"]
    fields: dict = {"processed_at": utcnow(), "processor_version": VERSION, "error": None}
    try:
        if kind == "image":
            data = data if data is not None else await storage.read(blob_path(course, ch, sha))
            out, mime, info = await asyncio.to_thread(_image, data, meta["content_type"], limits.image.model_max_px)
            model = []
            if out is not None:
                ext = "png" if mime == "image/png" else "jpg"
                path = derived_path(course, ch, sha, f"model.{ext}")
                await storage.put(path, out, mime)
                model = [{"name": f"model.{ext}", "path": path, "mime": mime}]
            fields.update(derived={"model": model}, info={**(meta.get("info") or {}), **info})
        elif kind == "lidar":
            data = data if data is not None else await storage.read(blob_path(course, ch, sha))
            ext = (meta.get("info") or {}).get("format") or meta.get("name", "").rsplit(".", 1)[-1].lower()
            ply, views, text, info = await asyncio.to_thread(
                _lidar, data, ext, meta.get("name", ""), limits.lidar.max_points, cfg().blobs.lidar_view_px)
            canonical = derived_path(course, ch, sha, "canonical.ply")
            await storage.put(canonical, ply, "application/x-ply")
            model = []
            for name, png in views.items():
                path = derived_path(course, ch, sha, f"{name}.png")
                await storage.put(path, png, "image/png")
                model.append({"name": f"{name}.png", "path": path, "mime": "image/png"})
            fields.update(derived={"canonical": canonical, "model": model, "summary": text},
                          info={**(meta.get("info") or {}), **info})
        else:  # video, audio: the model reads the original
            fields.update(derived={"model": []})
        fields["status"] = "ready"
    except Exception as e:  # noqa: BLE001  (bad media must not break the request)
        logging.warning("Processing blob %s (%s) failed: %s", sha[:12], kind, e)
        fields.update(status="failed", error=f"{type(e).__name__}: {e}"[:300])
    await store.update_blob(ch, sha, fields)
    return fields


# ---------------------------------------------------------------------------
# What the model sees
# ---------------------------------------------------------------------------

def _fmt_s(s: float) -> str:
    return f"{s:.0f} s" if s < 600 else f"{s / 60:.0f} min"


def model_parts(meta: dict, storage: BlobStorage, course: dict, ch: str, limits: MediaLimits) -> tuple[list[dict], str]:
    """``(parts, description)`` for one blob. ``parts`` is empty when the
    model cannot be shown it (yet); the description says so."""
    kind, name, status = meta["kind"], meta.get("name") or "", meta.get("status")
    label = f"{kind} {name}".strip()
    info, derived = meta.get("info") or {}, meta.get("derived") or {}
    original = {"file_data": {"file_uri": storage.uri(blob_path(course, ch, meta["sha256"])),
                              "mime_type": meta["content_type"]}}
    if status == "failed":
        return [], f"{label} (could not be processed: {meta.get('error') or 'unknown error'})"
    if kind == "image":
        model = derived.get("model") or []
        if model:
            m = model[0]
            return [{"file_data": {"file_uri": storage.uri(m["path"]), "mime_type": m["mime"]}}], label
        if meta["content_type"] in MODEL_IMAGE_TYPES:
            return [original], label
        return [], f"{label} (not processed yet)"
    if status != "ready":
        return [], f"{label} (not processed yet)"
    if kind == "video":
        v = limits.video
        part = {**original, "video_metadata": {"fps": v.model_fps}}
        if v.model_resolution:
            part["media_resolution"] = v.model_resolution
        dur = info.get("duration_s")
        if v.max_seconds and (dur is None or dur > v.max_seconds):
            part["video_metadata"]["end_offset"] = f"{v.max_seconds:g}s"
        note = label
        if dur is not None:
            note += f" ({_fmt_s(dur)}" + (f"; the first {_fmt_s(v.max_seconds)} are shown" if v.max_seconds and dur > v.max_seconds else "") + ")"
        return [part], note
    if kind == "audio":
        dur = info.get("duration_s")
        return [original], label + (f" ({_fmt_s(dur)})" if dur is not None else "")
    if kind == "lidar":
        parts = [{"text": derived.get("summary") or label}]
        parts += [{"file_data": {"file_uri": storage.uri(m["path"]), "mime_type": m["mime"]}}
                  for m in derived.get("model") or []]
        return parts, f"{label} (shown as rendered views and a summary)"
    return [], label
