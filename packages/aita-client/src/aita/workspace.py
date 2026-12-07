"""Incremental workspace sync (ARCHITECTURE §15.2).

:class:`WorkspaceSync` turns the current notebook into the cells the server
does not have yet. It remembers, per cell, the content hash the server last
acknowledged (seeded from ``GET …/workspace``), so each sync sends only the
cells that changed, the cells that were deleted, and the order when it moved.
A stale base revision (409: another device synced) reloads the server's
manifest and sends the difference again.
"""

from __future__ import annotations

from aita_format import cells as C
from aita_format import items as I

from aita.errors import AitaError

# The server cuts synced content to these sizes before hashing (platform-config
# ``storage.workspace_*``); cutting the same way keeps the hashes equal.
CELL_CHARS = 100_000
OUTPUT_CHARS = 20_000


def _cut(s: str, n: int) -> str:
    return s if len(s) <= n else s[:n]


def notebook_cells(nb: dict) -> list[dict]:
    """The notebook as workspace cells: ``{cell_id, item_id, role, cell_type,
    source, outputs_text, outputs_error, results, blobs, sha256}``."""
    out = []
    for i, cell in enumerate(C.cells(nb)):
        stamp = I.stamp_of(cell) or {}
        ctype = C.cell_type(cell)
        source = _cut(C.source(cell), CELL_CHARS)
        text = err = ""
        results: dict = {}
        blobs: list[str] = []
        if ctype == "code":
            o = C.outputs(cell)
            text, err = _cut(o.text, OUTPUT_CHARS), _cut(o.error, OUTPUT_CHARS // 4)
            results, blobs = o.results, [b["sha256"] for b in o.blobs]
        cid = stamp.get("cell_id") or I.cell_id_of(cell, i)
        c = {"cell_id": cid, "cell_type": ctype if ctype in ("code", "markdown", "raw") else "code",
             "source": source, "outputs_text": text, "outputs_error": err,
             "sha256": I.content_sha(source, text, err, results, blobs)}
        if stamp.get("item_id"):
            c["item_id"], c["role"] = stamp["item_id"], stamp.get("role")
        if results:
            c["results"] = results
        if blobs:
            c["blobs"] = blobs
        out.append(c)
    # Duplicate ids (a copied cell keeps its id in some front ends): the later copy becomes a new cell.
    seen: set[str] = set()
    for c in out:
        if c["cell_id"] in seen:
            base = c["cell_id"][:56]
            n = 2
            while f"{base}-{n}" in seen:
                n += 1
            c["cell_id"] = f"{base}-{n}"
            c.pop("item_id", None)
            c.pop("role", None)
        seen.add(c["cell_id"])
    return out


class WorkspaceSync:
    def __init__(self, api, ch: str, aid: str):
        self.api, self.ch, self.aid = api, ch, aid
        self.rev: int | None = None
        self.known: dict[str, str] = {}  # cell_id -> sha256 the server holds
        self.order: list[str] = []

    def _load(self) -> None:
        m = self.api.workspace(self.ch, self.aid)
        self.rev = int(m["rev"])
        self.known = {cid: c.get("sha256") or "" for cid, c in m["cells"].items()}
        self.order = list(m["order"])

    def diff(self, nb: dict) -> dict:
        """The sync body for *nb* against what the server holds. The
        ``_shas`` key is local bookkeeping; :meth:`wire` strips it."""
        if self.rev is None:
            self._load()
        cells = notebook_cells(nb)
        order = [c["cell_id"] for c in cells]
        wire = ("cell_id", "item_id", "role", "cell_type", "source", "outputs_text", "outputs_error",
                "results", "blobs")
        body: dict = {"base_rev": self.rev,
                      "cells": [{k: c[k] for k in wire if k in c} for c in cells
                                if self.known.get(c["cell_id"]) != c["sha256"]]}
        removed = [cid for cid in self.known if cid not in set(order)]
        if removed:
            body["removed"] = removed
        if order != self.order:
            body["order"] = order
        body["_shas"] = {c["cell_id"]: c["sha256"] for c in cells}
        return body

    @staticmethod
    def wire(body: dict) -> dict:
        return {k: v for k, v in body.items() if k != "_shas"}

    def acknowledge(self, body: dict, rev: int) -> None:
        """Record that the server applied *body* and is now at *rev*."""
        self.rev = rev
        self.known = dict(body["_shas"])
        self.order = list(self.known)

    def stale(self) -> None:
        """Forget what the server holds; the next :meth:`diff` reloads it."""
        self.rev = None

    def push(self, nb: dict) -> int:
        """Sync *nb* now and return the server's revision. When another
        device synced in between (409), reload and send the difference again."""
        for attempt in (1, 2):
            body = self.diff(nb)
            try:
                rev = self.api.sync_workspace(self.ch, self.aid, self.wire(body))["rev"]
            except AitaError as e:
                if e.status != 409 or attempt == 2:
                    raise
                self.stale()
                continue
            self.acknowledge(body, rev)
            return rev
        raise AssertionError("unreachable")
