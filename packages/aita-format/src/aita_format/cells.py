"""Low-level helpers for .ipynb cell dicts (nbformat v4 JSON)."""

from __future__ import annotations

import copy
import json
import re
from typing import Any

from .model import BLOB_MIME, RESULT_MIME, Image, Outputs

Cell = dict[str, Any]
Notebook = dict[str, Any]

_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def unwrap(nb: Notebook) -> Notebook:
    """Accept Colab's ``{'ipynb': {...}}`` envelope as well as a plain notebook."""
    if "cells" not in nb and isinstance(nb.get("ipynb"), dict):
        return nb["ipynb"]
    return nb


def cells(nb: Notebook) -> list[Cell]:
    return unwrap(nb).get("cells", [])


def source(cell: Cell) -> str:
    src = cell.get("source", "")
    return "".join(src) if isinstance(src, list) else (src or "")


def cell_type(cell: Cell) -> str:
    return cell.get("cell_type", "")


def _text(v: Any) -> str:
    return "".join(v) if isinstance(v, list) else (v or "")


def result_of(v: Any) -> dict[str, Any]:
    """A RESULT_MIME output value as a dict (nbformat stores JSON types as
    objects; some front ends store a JSON string). Non-objects are ignored."""
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        v = "".join(v)
    if isinstance(v, str):
        try:
            v = json.loads(v)
        except ValueError:
            return {}
    return dict(v) if isinstance(v, dict) else {}


def outputs(cell: Cell) -> Outputs:
    """Collect stream / result / error text, images and structured results from a code cell."""
    out = Outputs()
    for o in cell.get("outputs", []) or []:
        ot = o.get("output_type")
        if ot == "stream":
            out.text += _text(o.get("text"))
        elif ot == "error":
            tb = _ANSI.sub("", "\n".join(o.get("traceback", []) or []))
            out.error += f"{o.get('ename', '')}: {o.get('evalue', '')}\n{tb}".strip() + "\n"
        elif ot in ("execute_result", "display_data"):
            data = o.get("data", {}) or {}
            if RESULT_MIME in data:
                out.results.update(result_of(data[RESULT_MIME]))
                continue  # its text/plain is only a repr of the same object
            if isinstance(data.get(BLOB_MIME), dict) and data[BLOB_MIME].get("sha256"):
                out.blobs.append(dict(data[BLOB_MIME]))
                continue
            img = next((m for m in ("image/png", "image/jpeg") if m in data), None)
            if img:
                out.images.append(Image(mime=img, data=_text(data[img]).strip()))
            elif "text/plain" in data:
                out.text += _text(data["text/plain"]) + "\n"
    return out


def merge_outputs(items: list[Outputs]) -> Outputs:
    merged = Outputs()
    for o in items:
        merged.text += o.text
        merged.error += o.error
        merged.images.extend(o.images)
        merged.results.update(o.results)
        merged.blobs.extend(o.blobs)
    return merged


def trim_notebook(nb: Notebook, max_text_chars: int = 20_000, max_image_bytes: int = 400_000,
                  max_images: int = 20) -> Notebook:
    """Return a copy of *nb* with oversized outputs removed or truncated.

    Used by clients before upload (Colab's get_ipynb fails on huge outputs)
    and by the server before prompting. Keeps the most recent images.
    """
    nb = copy.deepcopy(unwrap(nb))
    budget_images = max_images
    for cell in reversed(nb.get("cells", [])):
        new_outs = []
        for o in cell.get("outputs", []) or []:
            o = dict(o)
            if "text" in o:
                t = _text(o["text"])
                if len(t) > max_text_chars:
                    o["text"] = t[:max_text_chars] + "\n... [output truncated] ...\n"
            data = dict(o.get("data", {}) or {})
            for mime in list(data):
                v = _text(data[mime])
                if mime.startswith("image/"):
                    if mime not in ("image/png", "image/jpeg") or len(v) > max_image_bytes or budget_images <= 0:
                        data.pop(mime)
                    else:
                        budget_images -= 1
                elif mime == BLOB_MIME:
                    pass  # a small reference; always kept
                elif mime == RESULT_MIME:
                    if len(json.dumps(data[mime], default=str)) > max_text_chars:
                        data.pop(mime)  # truncated JSON is useless; drop it whole
                elif mime == "text/plain":
                    if len(v) > max_text_chars:
                        data[mime] = v[:max_text_chars] + "\n... [output truncated] ..."
                else:
                    # HTML, widgets, JS, 3D viewers: not useful to the LLM and often huge.
                    data.pop(mime)
            if "data" in o:
                if not data:
                    continue
                o["data"] = data
            new_outs.append(o)
        if "outputs" in cell:
            cell["outputs"] = new_outs
    return nb


def normalize_text(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip().lower()


def objectives(cell: Cell) -> list[str]:
    """Learning objectives from ``metadata.aita.objectives`` (any format)."""
    v = ((cell.get("metadata") or {}).get("aita") or {}).get("objectives") or []
    return [str(x) for x in v] if isinstance(v, list) else [str(v)]
