"""Items, cell roles and stamped student notebooks (ARCHITECTURE §15.2, §16).

Every cell of an instructor notebook belongs to an **item** and has a
**role**:

* item ids: the question id for a question's cells; ``_preamble`` /
  ``_epilogue`` for material before the first / after the last question;
  or an explicit ``metadata.aita.item_id`` set by the instructor;
* roles: ``instruction`` (preamble/epilogue), ``context`` (lead-in to a
  question), ``prompt``, ``answer`` (the solution region), ``placeholder``
  (Otter's student prompt), ``test``, ``marker`` (format delimiters, v1
  buttons) and ``chat`` (legacy chat cells).

:func:`release` builds the *student* notebook from the instructor notebook:
solutions blanked, tests/markers removed, and every cell stamped with
``metadata.aita = {item_id, role, cell_id}``. :func:`stamped_responses`
then reads a student's answers from those stamps, which survives edited
prompts, reordering and added scratch cells, and is the same mechanism a
server-delivered item (content graph) uses.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

from . import cells as C
from . import legacy, nbgrader, otter
from .model import EPILOGUE, PREAMBLE, Assignment, Response

ROLES = ("instruction", "context", "prompt", "answer", "placeholder", "test", "marker", "chat")
_CELL_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_HIDDEN_TESTS = re.compile(r"^[ \t]*### BEGIN HIDDEN TESTS.*?^[ \t]*### END HIDDEN TESTS[ \t]*\n?", re.M | re.S)

PLACEHOLDER = {
    "nbgrader": {"code": "# YOUR CODE HERE\n", "markdown": "YOUR ANSWER HERE"},
    "otter": {"code": "...\n", "markdown": "_Type your answer here, replacing this text._"},
    "legacy": {"code": "##Ans\n", "markdown": "##Ans\n"},
}


@dataclass
class CellSeg:
    index: int
    cell_id: str
    item_id: str
    role: str
    sha256: str
    cell_type: str


def sha256(text: str) -> str:
    return hashlib.sha256((text or "").encode()).hexdigest()


def canonical_json(results: dict[str, Any] | None) -> str:
    """Sorted keys, compact separators, UTF-8: the form hashed and stored."""
    if not results:
        return ""
    return json.dumps(results, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def content_sha(source: str, outputs_text: str = "", outputs_error: str = "",
                results: dict[str, Any] | None = None, blobs: list[str] | None = None) -> str:
    """Hash of a cell's content, used by clients and the server to detect changes::

        sha256(source "\\0" outputs_text "\\0" outputs_error
               ["\\0" canonical_json(results)] ["\\0" "blobs:" sha,sha,...])

    The results and blobs parts are present only when non-empty; *blobs* are
    the sha256 of the cell's media references (output images), in order.
    """
    parts = [source or "", outputs_text or "", outputs_error or ""]
    if results:
        parts.append(canonical_json(results))
    if blobs:
        parts.append("blobs:" + ",".join(blobs))
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


def cell_sha(cell: dict) -> str:
    """:func:`content_sha` of a notebook cell."""
    if C.cell_type(cell) != "code":
        return content_sha(C.source(cell))
    o = C.outputs(cell)
    return content_sha(C.source(cell), o.text, o.error, o.results, [b["sha256"] for b in o.blobs])


def cell_id_of(cell: dict, index: int) -> str:
    """nbformat 4.5 ``id``, else Colab's ``metadata.id``, else positional."""
    for cid in (cell.get("id"), (cell.get("metadata") or {}).get("id")):
        if isinstance(cid, str) and _CELL_ID.match(cid):
            return cid
    return f"aita-{index:04d}"


def stamp_of(cell: dict) -> dict | None:
    st = ((cell.get("metadata") or {}).get("aita") or {})
    return st if isinstance(st, dict) and st.get("item_id") else None


def segment(nb, assignment: Assignment) -> list[CellSeg]:
    """Item id and role of every cell of the *instructor* notebook."""
    tags: dict[int, tuple[str, str]] = {}
    fmt = assignment.format
    if fmt == "nbgrader":
        nbgrader._parse(nb, tags)
    elif fmt == "otter":
        otter.read(nb, tags)
    elif fmt == "legacy":
        legacy._parse(nb, tags)
    else:
        raise ValueError(f"unknown format {fmt!r}")
    out = []
    last_item = PREAMBLE
    for i, cell in enumerate(C.cells(nb)):
        item, role = tags.get(i, (last_item, "context"))
        explicit = stamp_of(cell)
        if explicit:  # instructor-named item (e.g. an instruction node of a content graph)
            item = str(explicit["item_id"])
            role = explicit.get("role") if explicit.get("role") in ROLES else role
        last_item = item
        out.append(CellSeg(i, cell_id_of(cell, i), item, role, cell_sha(cell), C.cell_type(cell)))
    # Positional ids must not collide with real ones.
    seen: set[str] = set()
    for s in out:
        if s.cell_id in seen:
            s.cell_id = f"aita-{s.index:04d}"
        seen.add(s.cell_id)
    return out


def items(segments: list[CellSeg]) -> list[dict]:
    """Ordered items with their cell ids (the item list a client or graph refers to)."""
    out: list[dict] = []
    for s in segments:
        if not out or out[-1]["item_id"] != s.item_id:
            out.append({"item_id": s.item_id, "cell_ids": []})
        out[-1]["cell_ids"].append(s.cell_id)
    return out


def release(nb, assignment: Assignment) -> tuple[dict, list[CellSeg]]:
    """Build the stamped *student* notebook. Returns ``(notebook, segments)``.

    Per question item: Otter placeholder cells become the answer cells;
    otherwise the first solution cell is replaced by the format's
    placeholder and further solution cells are dropped. Otter tests and all
    markers and legacy chat cells are dropped; nbgrader tests are kept with
    hidden tests stripped. Non-answer cells are locked (``editable`` and
    ``deletable`` false), which JupyterLab and nbgrader honour.
    """
    src_nb = C.unwrap(nb)
    segs = segment(src_nb, assignment)
    has_placeholder = {s.item_id for s in segs if s.role == "placeholder"}
    seen_answer: set[str] = set()
    cells_out, segs_out = [], []
    ph = PLACEHOLDER.get(assignment.format, PLACEHOLDER["nbgrader"])
    for s, cell in zip(segs, C.cells(src_nb), strict=True):
        role = s.role
        if role in ("marker", "chat") or (role == "test" and assignment.format != "nbgrader"):
            continue
        cell = copy.deepcopy(cell)
        if role == "answer":
            if s.item_id in has_placeholder or s.item_id in seen_answer:
                continue
            seen_answer.add(s.item_id)
            src = ph.get(s.cell_type, ph["markdown"])
            if assignment.format == "legacy":
                first = C.source(cell).splitlines()[0] if C.source(cell) else "##Ans"
                src = first + "\n"
            cell["source"] = src
            if "outputs" in cell:
                cell["outputs"] = []
                cell["execution_count"] = None
        elif role == "placeholder":
            role = "answer"
            seen_answer.add(s.item_id)
        elif role == "test":
            cell["source"] = _HIDDEN_TESTS.sub("", C.source(cell))
        md = cell.setdefault("metadata", {})
        is_answer = role == "answer"
        blank = sha256(C.source(cell)) if is_answer else None
        md["aita"] = {**(md.get("aita") or {}), "item_id": s.item_id, "role": role, "cell_id": s.cell_id}
        if blank:
            md["aita"]["blank_sha256"] = blank
        if not is_answer:
            md["editable"] = False
            md["deletable"] = False
        cell["id"] = s.cell_id
        cells_out.append(cell)
        segs_out.append(CellSeg(len(cells_out) - 1, s.cell_id, s.item_id, role, cell_sha(cell), s.cell_type))
    # A question without any answer region (instructor left it out) still
    # needs a stamped place for the student to answer: add one after it.
    kinds = {q.id: q.kind for q in assignment.questions}
    for qid in [q.id for q in assignment.questions if q.id not in seen_answer]:
        last = max((k for k, sg in enumerate(segs_out) if sg.item_id == qid), default=None)
        if last is None:
            continue
        ctype = "code" if kinds[qid] == "code" else "markdown"
        src = ph.get(ctype, ph["markdown"])
        cid = "aita-ans-" + re.sub(r"[^A-Za-z0-9_-]", "-", qid)[:50]
        cell = {"cell_type": ctype, "id": cid, "source": src,
                "metadata": {"aita": {"item_id": qid, "role": "answer", "cell_id": cid, "blank_sha256": sha256(src)}}}
        if ctype == "code":
            cell.update(outputs=[], execution_count=None)
        cells_out.insert(last + 1, cell)
        segs_out.insert(last + 1, CellSeg(last + 1, cid, qid, "answer", cell_sha(cell), ctype))
    for k, sg in enumerate(segs_out):
        sg.index = k
    out = {k: copy.deepcopy(v) for k, v in src_nb.items() if k != "cells"}
    out["cells"] = cells_out
    out["nbformat"], out["nbformat_minor"] = 4, max(5, int(out.get("nbformat_minor") or 0))
    out.setdefault("metadata", {})["aita"] = {"format": assignment.format, "stamped": True}
    return out, segs_out


def is_stamped(nb) -> bool:
    return any(stamp_of(c) for c in C.cells(nb))


def stamped_responses(nb, assignment: Assignment) -> dict[str, Response]:
    """Answers from a stamped notebook: an item's answer cells plus any
    unstamped (student-added) cells below them, up to the next stamped cell
    of another item. An answer cell still equal to its placeholder is blank."""
    wanted = {q.id for q in assignment.questions}
    texts: dict[str, list[str]] = {}
    outs: dict[str, list] = {}
    current: str | None = None
    for cell in C.cells(nb):
        st = stamp_of(cell)
        if st:
            current = str(st["item_id"]) if st.get("role") == "answer" else None
            if current is None:
                continue
            if st.get("blank_sha256") and sha256(C.source(cell)) == st["blank_sha256"]:
                texts.setdefault(current, [])
                continue
        elif current is None:
            continue
        if current not in wanted:
            continue
        texts.setdefault(current, []).append(C.source(cell))
        if C.cell_type(cell) == "code":
            outs.setdefault(current, []).append(C.outputs(cell))
    return {qid: Response(question_id=qid, text="\n".join(t for t in ts if t.strip()).strip("\n"),
                          outputs=C.merge_outputs(outs.get(qid, [])))
            for qid, ts in texts.items()}


__all__ = ["CellSeg", "EPILOGUE", "PREAMBLE", "ROLES", "canonical_json", "cell_id_of", "cell_sha", "content_sha",
           "is_stamped", "items", "release", "segment", "sha256", "stamp_of", "stamped_responses"]
