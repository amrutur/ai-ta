"""Media limits, type classification and content checks (ARCHITECTURE §15.3-15.4).

Effective limits for a course, later winning:

1. ``media_limits`` in platform-config.yaml (and the operator file);
2. Firestore ``platform/config.media_limits`` (runtime override);
3. the course's org policy, ``orgs/{org}.policies.media_limits`` (may only lower them);
4. ``courses/{ch}.media_limits``, set only by a platform admin.

Checks done here need only the first bytes of a file (``blobs.sniff_bytes``):
the type's magic bytes, and for LiDAR the point count from the header.
Durations of audio and video are checked by the media processor (step 4).
"""

from __future__ import annotations

import re
import struct

from platform_config import MediaLimits, deep_merge
from platform_config import get as cfg

KINDS = ("image", "video", "audio", "lidar")
LIDAR_CONTENT_TYPES = {"ply": "application/x-ply", "pcd": "application/x-pcd",
                       "las": "application/vnd.las", "laz": "application/vnd.laszip"}


class MediaError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def effective_limits(platform_doc: dict | None, course: dict | None, org: dict | None = None) -> MediaLimits:
    """Platform defaults, then the platform override, the org's policy, the course's override."""
    data = cfg().media_limits.model_dump()
    org_layer = ((org or {}).get("policies") or {}).get("media_limits")
    for layer in ((platform_doc or {}).get("media_limits"), org_layer, (course or {}).get("media_limits")):
        if isinstance(layer, dict):
            data = deep_merge(data, layer)
    return MediaLimits.model_validate(data)


def _ext(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in (name or "") else ""


def classify(content_type: str, name: str, limits: MediaLimits) -> tuple[str, str]:
    """``(kind, content_type)`` for an upload, or MediaError(415).

    LiDAR is recognised by file extension (its MIME types are not standard)
    and gets a canonical content type; other kinds by content type.
    """
    ext = _ext(name)
    if ext in limits.lidar.types:
        return "lidar", LIDAR_CONTENT_TYPES.get(ext, "application/octet-stream")
    ct = (content_type or "").split(";")[0].strip().lower()
    for kind in ("image", "video", "audio"):
        if ct in getattr(limits, kind).types:
            return kind, ct
    accepted = sorted({*limits.image.types, *limits.video.types, *limits.audio.types,
                       *(f".{e}" for e in limits.lidar.types)})
    raise MediaError(415, f"Unsupported file type {ct or ext or '?'}; accepted: {', '.join(accepted)}.")


def check_size(kind: str, size: int, limits: MediaLimits) -> None:
    max_bytes = int(getattr(limits, kind).max_mb * 1024 * 1024)
    if size > max_bytes:
        raise MediaError(413, f"The {kind} is {size / 1048576:.1f} MB; the limit is "
                              f"{getattr(limits, kind).max_mb:g} MB.")


# ---------------------------------------------------------------------------
# Content checks on the first bytes
# ---------------------------------------------------------------------------

def _is_mp3(h: bytes) -> bool:
    return h[:3] == b"ID3" or (len(h) > 1 and h[0] == 0xFF and (h[1] & 0xE0) == 0xE0)


_ISO_BMFF = (b"ftyp", b"moov", b"wide", b"mdat", b"free", b"skip")
_MAGIC = {
    "image/png": lambda h: h[:8] == b"\x89PNG\r\n\x1a\n",
    "image/jpeg": lambda h: h[:3] == b"\xff\xd8\xff",
    "image/gif": lambda h: h[:6] in (b"GIF87a", b"GIF89a"),
    "image/webp": lambda h: h[:4] == b"RIFF" and h[8:12] == b"WEBP",
    "video/mp4": lambda h: h[4:8] in _ISO_BMFF,
    "video/quicktime": lambda h: h[4:8] in _ISO_BMFF,
    "video/webm": lambda h: h[:4] == b"\x1a\x45\xdf\xa3",
    "audio/mp4": lambda h: h[4:8] in _ISO_BMFF,
    "audio/wav": lambda h: h[:4] == b"RIFF" and h[8:12] == b"WAVE",
    "audio/mpeg": _is_mp3,
    "audio/ogg": lambda h: h[:4] == b"OggS",
    "audio/flac": lambda h: h[:4] == b"fLaC",
}


def lidar_points(ext: str, head: bytes) -> int:
    """Point count from a PLY, PCD or LAS/LAZ header; MediaError(415) if the header is not one."""
    if ext == "ply":
        if not head.startswith(b"ply"):
            raise MediaError(415, "Not a PLY file.")
        header = head.split(b"end_header", 1)[0].decode("latin-1")
        m = re.search(r"^element\s+vertex\s+(\d+)", header, re.M)
        if not m:
            raise MediaError(415, "PLY header has no vertex element.")
        return int(m.group(1))
    if ext == "pcd":
        header = head[:8192].decode("latin-1", errors="replace")
        if not re.search(r"^(# \.PCD|VERSION|FIELDS)", header, re.M):
            raise MediaError(415, "Not a PCD file.")
        m = re.search(r"^POINTS\s+(\d+)", header, re.M)
        if m:
            return int(m.group(1))
        w, h = re.search(r"^WIDTH\s+(\d+)", header, re.M), re.search(r"^HEIGHT\s+(\d+)", header, re.M)
        if not (w and h):
            raise MediaError(415, "PCD header has no POINTS or WIDTH/HEIGHT.")
        return int(w.group(1)) * int(h.group(1))
    if ext in ("las", "laz"):
        if head[:4] != b"LASF" or len(head) < 111:
            raise MediaError(415, f"Not a {ext.upper()} file.")
        n = struct.unpack_from("<I", head, 107)[0]       # legacy point count
        if head[25] >= 4 and len(head) >= 255:            # LAS 1.4: 64-bit count
            n = max(n, struct.unpack_from("<Q", head, 247)[0])
        return n
    raise MediaError(415, f"Unknown LiDAR format .{ext}.")


def check_content(kind: str, content_type: str, name: str, head: bytes, limits: MediaLimits) -> dict:
    """Check the file's first bytes against its claimed type; returns extra metadata."""
    if kind == "lidar":
        ext = _ext(name)
        n = lidar_points(ext, head)
        if limits.lidar.max_points and n > limits.lidar.max_points:
            raise MediaError(413, f"The point cloud has {n:,} points; the limit is {limits.lidar.max_points:,}.")
        return {"format": ext, "points": n}
    test = _MAGIC.get(content_type)
    if test is not None and not test(head):
        raise MediaError(415, f"The file's content does not match its type {content_type}.")
    return {}
