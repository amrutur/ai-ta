"""Move notebook media out to a blob store and back (ARCHITECTURE §15.3).

:func:`extract_media` replaces inline images with :data:`BLOB_MIME`
references and returns the bytes, keyed by sha256, for the caller to store:

* code-cell outputs (``image/png``, ``image/jpeg``, ``image/gif``, ``image/webp``);
* markdown attachments (``![](attachment:fig.png)``);
* markdown ``data:image/...;base64,`` URIs, which become attachments first.

:func:`inline_media` reverses it with a fetch function, so plain Jupyter and
Colab, which cannot resolve references, get an ordinary notebook.
"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass

from . import cells as C
from .model import BLOB_MIME

IMAGE_MIMES = ("image/png", "image/jpeg", "image/gif", "image/webp")
_EXT = {"image/png": "png", "image/jpeg": "jpg", "image/gif": "gif", "image/webp": "webp"}
_DATA_URI = re.compile(r"data:(image/(?:png|jpeg|gif|webp));base64,([A-Za-z0-9+/=\s]+)")


@dataclass
class Media:
    mime: str
    data: bytes

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


def _decode(v) -> bytes | None:
    try:
        return base64.b64decode(C._text(v).replace("\n", ""), validate=False)
    except (binascii.Error, ValueError):
        return None


def _ref(m: Media) -> dict:
    return {"sha256": m.sha256, "mime": m.mime, "size": len(m.data)}


def _bundle_out(bundle: dict, found: dict[str, Media]) -> dict:
    """Replace the image entries of a MIME bundle by one reference."""
    mime = next((m for m in IMAGE_MIMES if m in bundle), None)
    if mime is None:
        return bundle
    data = _decode(bundle[mime])
    if not data:
        return bundle
    m = Media(mime, data)
    found[m.sha256] = m
    out = {k: v for k, v in bundle.items() if k not in IMAGE_MIMES}
    out[BLOB_MIME] = _ref(m)
    return out


def extract_media(nb) -> tuple[dict, dict[str, Media]]:
    """Return ``(notebook with references, {sha256: Media})``. *nb* is not modified."""
    nb = copy.deepcopy(C.unwrap(nb))
    found: dict[str, Media] = {}
    for cell in nb.get("cells", []):
        if C.cell_type(cell) == "markdown":
            src = C.source(cell)
            if "data:image/" in src:
                atts = cell.setdefault("attachments", {})

                def to_attachment(m: re.Match, atts: dict = atts) -> str:
                    data = _decode(m.group(2))
                    if not data:
                        return m.group(0)
                    media = Media(m.group(1), data)
                    name = f"aita-{media.sha256[:12]}.{_EXT[media.mime]}"
                    atts[name] = {media.mime: base64.b64encode(data).decode()}
                    return f"attachment:{name}"

                cell["source"] = _DATA_URI.sub(to_attachment, src)
            for name, bundle in list((cell.get("attachments") or {}).items()):
                if isinstance(bundle, dict):
                    cell["attachments"][name] = _bundle_out(bundle, found)
        for o in cell.get("outputs", []) or []:
            if o.get("output_type") in ("execute_result", "display_data") and isinstance(o.get("data"), dict):
                o["data"] = _bundle_out(o["data"], found)
    return nb, found


def media_refs(nb) -> list[tuple[int, dict]]:
    """``[(cell_index, reference)]`` for every reference in *nb*, in order."""
    out = []
    for i, cell in enumerate(C.cells(nb)):
        bundles = list((cell.get("attachments") or {}).values())
        bundles += [o.get("data") for o in cell.get("outputs", []) or []]
        for b in bundles:
            if isinstance(b, dict) and isinstance(b.get(BLOB_MIME), dict):
                out.append((i, b[BLOB_MIME]))
    return out


def inline_media(nb, fetch: Callable[[str], bytes | None]) -> dict:
    """Return a copy of *nb* with references replaced by inline bytes from
    ``fetch(sha256)``. References that cannot be fetched are left in place."""
    nb = copy.deepcopy(C.unwrap(nb))

    def bundle_in(b: dict) -> dict:
        ref = b.get(BLOB_MIME)
        if not isinstance(ref, dict):
            return b
        data = fetch(ref.get("sha256", ""))
        if data is None:
            return b
        out = {k: v for k, v in b.items() if k != BLOB_MIME}
        out[ref.get("mime") or "image/png"] = base64.b64encode(data).decode()
        return out

    for cell in nb.get("cells", []):
        for name, b in list((cell.get("attachments") or {}).items()):
            if isinstance(b, dict):
                cell["attachments"][name] = bundle_in(b)
        for o in cell.get("outputs", []) or []:
            if isinstance(o.get("data"), dict):
                o["data"] = bundle_in(o["data"])
    return nb


__all__ = ["IMAGE_MIMES", "Media", "extract_media", "inline_media", "media_refs"]
