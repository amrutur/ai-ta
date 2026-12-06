"""Per-student workspaces: item-keyed cells with incremental sync (ARCHITECTURE §15.2).

A workspace mirrors one student's notebook for one assignment:

    rev        increases on every change; clients send ``base_rev``
    order      cell ids in notebook order
    cells      {cell_id: {item_id | None, role, sha256, origin}}
               origin "release": unchanged from the stamped notebook
               origin "student": content stored under contents/{sha256}
    blank      {cell_id: sha256 of the released placeholder} for answer cells
    delivered  item ids served to the student (all items for a static assignment)
    path       item visits (content graph, §16; empty for static assignments)

Content hash: ``aita_format.content_sha`` (clients compute the same to
detect changes)::

    sha256(source "\\0" outputs_text "\\0" outputs_error ["\\0" canonical_json(results)]
           ["\\0" "blobs:" sha,sha,...])

``blobs`` are the sha256 of the cell's output media, uploaded via ``blobs:check``.

``results`` are instructor-defined structured outputs (device state,
simulation metrics; ``aita_format.RESULT_MIME``). They are stored as
canonical JSON (``results_json``) because Firestore cannot hold nested arrays.

Unstamped cells (added by the student) belong to the item of the nearest
stamped *answer* cell above them, exactly like ``aita_format.stamped_responses``.
"""

from __future__ import annotations

import hashlib
import json

from aita_format import canonical_json, content_sha
from fastapi import HTTPException

from platform_config import get as cfg
from v2.routes_blobs import can_read
from v2.store import Store, utcnow

ANSWER_ROLES = ("answer",)


def _cut(s: str, n: int) -> str:
    return s if len(s) <= n else s[:n]


def new_workspace(email: str, aid: str, release: dict | None) -> dict:
    cells, order, blank = {}, [], {}
    for c in (release or {}).get("cells", []):
        order.append(c["cell_id"])
        cells[c["cell_id"]] = {"item_id": c["item_id"], "role": c["role"], "sha256": c["sha256"], "origin": "release"}
        if c.get("blank_sha256"):
            blank[c["cell_id"]] = c["blank_sha256"]
    return {"student": email, "assignment_id": aid, "rev": 0, "order": order, "cells": cells, "blank": blank,
            "delivered": [i["item_id"] for i in (release or {}).get("items", [])], "path": [],
            "assignment_version": (release or {}).get("version"), "created_at": utcnow(), "updated_at": utcnow()}


async def load(store: Store, ch: str, aid: str, email: str) -> dict:
    ws = await store.get_workspace(ch, aid, email)
    if ws is None:
        ws = new_workspace(email, aid, await store.get_release(ch, aid))
    return ws


async def apply_sync(store: Store, ch: str, aid: str, email: str, ws: dict, sync) -> dict:
    """Apply a ``WorkspaceSync`` to *ws*, persist it, and return it.

    Raises 409 ``{"error": "resync", "rev": n}`` when the client's base
    revision is stale (unless it sent a full snapshot).
    """
    lim = cfg().storage
    if not sync.full and sync.base_rev != ws["rev"]:
        raise HTTPException(409, {"error": "resync", "rev": ws["rev"],
                                  "message": "Workspace changed elsewhere; send a full snapshot."})
    cells = dict(ws["cells"])
    if sync.full:  # cells not re-sent keep their released content
        cells = {cid: m for cid, m in cells.items() if m.get("origin") == "release"}
    refs = sorted({b for c in sync.cells for b in c.blobs})
    if refs:
        metas = await store.get_blobs(ch, refs)
        bad = [b for b in refs if not can_read(metas.get(b), email, staff=False)]
        if bad:
            raise HTTPException(422, f"Unknown blobs (upload them via blobs:check first): {', '.join(b[:12] for b in bad)}")
    contents: dict[str, dict] = {}
    for c in sync.cells:
        source = _cut(c.source, lim.workspace_cell_chars)
        out_t = _cut(c.outputs_text, lim.workspace_output_chars)
        out_e = _cut(c.outputs_error, lim.workspace_output_chars // 4)
        res_json = canonical_json(c.results)
        if len(res_json.encode()) > lim.workspace_result_bytes:
            raise HTTPException(413, f"Cell {c.cell_id}: results exceed {lim.workspace_result_bytes} bytes. "
                                     "Report a summary and attach large data as a file.")
        sha = content_sha(source, out_t, out_e, c.results, c.blobs)
        prev = cells.get(c.cell_id) or {}
        item = c.item_id if c.item_id is not None else prev.get("item_id")
        role = c.role if c.role is not None else (prev.get("role") or ("scratch" if item is None else "answer"))
        cells[c.cell_id] = {"item_id": item, "role": role, "sha256": sha, "origin": "student"}
        contents[sha] = {"source": source, "cell_type": c.cell_type, "outputs_text": out_t, "outputs_error": out_e,
                         "results_json": res_json, "blobs": list(c.blobs)}
    for cid in sync.removed:
        cells.pop(cid, None)

    if sync.order is not None:
        if len(set(sync.order)) != len(sync.order) or set(sync.order) != set(cells):
            raise HTTPException(422, "order must list every workspace cell exactly once.")
        order = list(sync.order)
    else:
        order = [cid for cid in ws["order"] if cid in cells]
        order += [cid for cid in cells if cid not in set(order)]
    if len(order) > lim.workspace_max_cells:
        raise HTTPException(413, f"The notebook has more than {lim.workspace_max_cells} cells.")

    changed = bool(sync.cells or sync.removed) or order != ws["order"] or sync.full
    ws = {**ws, "cells": cells, "order": order}
    if changed:
        ws["rev"] = int(ws["rev"]) + 1
        ws["updated_at"] = utcnow()
        if contents:
            await store.put_cell_contents(ch, aid, email, contents)
        await store.put_workspace(ch, aid, email, ws)
    return ws


async def answers(store: Store, ch: str, aid: str, email: str, ws: dict) -> dict[str, dict]:
    """``{item_id: {"text", "outputs_text", "outputs_error", "results", "blobs", "found"}}`` for answered items.

    ``results`` merges the item's cells' results in order (later keys win).
    An answer cell still at its released placeholder counts as blank.
    """
    current: str | None = None
    groups: dict[str, list[str]] = {}       # item -> student content shas, in order
    found: set[str] = set()
    for cid in ws["order"]:
        m = ws["cells"].get(cid) or {}
        if m.get("item_id") and m.get("role") != "scratch":
            current = m["item_id"] if m.get("role") in ANSWER_ROLES else None
            if current is None:
                continue
            found.add(current)
        elif current is None:
            continue
        if m.get("origin") == "student":
            groups.setdefault(current, []).append(m["sha256"])
    shas = sorted({s for ss in groups.values() for s in ss})
    contents = await store.get_cell_contents(ch, aid, email, shas) if shas else {}
    blank_sources = set(ws.get("blank", {}).values())
    out: dict[str, dict] = {item: {"text": "", "outputs_text": "", "outputs_error": "", "results": {},
                                   "blobs": [], "found": True} for item in found}
    for item, ss in groups.items():
        texts, o_t, o_e, res, blobs = [], [], [], {}, []
        for s in ss:
            c = contents.get(s)
            if not c:
                continue
            src = c.get("source", "")
            r = _results(c)
            if (hashlib.sha256(src.encode()).hexdigest() in blank_sources and not c.get("outputs_text")
                    and not r and not c.get("blobs")):
                continue  # untouched placeholder
            res.update(r)
            blobs.extend(b for b in c.get("blobs") or [] if b not in blobs)
            if src.strip():
                texts.append(src)
            if c.get("outputs_text"):
                o_t.append(c["outputs_text"])
            if c.get("outputs_error"):
                o_e.append(c["outputs_error"])
        out[item] = {"text": "\n".join(texts).strip("\n"), "outputs_text": "".join(o_t),
                     "outputs_error": "\n".join(o_e), "results": res, "blobs": blobs, "found": True}
    return out


def _results(content: dict) -> dict:
    try:
        return json.loads(content.get("results_json") or "{}")
    except ValueError:
        return {}
