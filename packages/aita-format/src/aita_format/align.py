"""Locate a student's answers using the instructor Assignment.

Used when a student notebook no longer carries format markers (Otter's
released notebooks), and as a fallback for any format. A question's region
starts after the cell that matches its prompt and ends at the next
question's prompt cell, at an Otter ``grader.check("<id>")`` cell, or at a
cell that matches the next question's instructor context.
"""

from __future__ import annotations

import re

from . import cells as C
from .model import Assignment, Response

_CHECK = re.compile(r"""grader\.check\(\s*["']([^"']+)["']\s*\)""")
_OTTER_COMMENT = re.compile(r"^[ \t]*<!--\s*(BEGIN|END)\s+QUESTION\s*-->[ \t]*$", re.IGNORECASE | re.MULTILINE)
_PREFIX = 160


def _matches_prompt(cell_text: str, prompt_norm: str) -> bool:
    if not prompt_norm:
        return False
    t = C.normalize_text(_OTTER_COMMENT.sub("", cell_text))
    if not t:
        return False
    return t == prompt_norm or (len(prompt_norm) >= 20 and t.startswith(prompt_norm[:_PREFIX]))


def responses(nb, assignment: Assignment) -> dict[str, Response]:
    cells = C.cells(nb)
    prompts = [(q.id, C.normalize_text(q.prompt)) for q in assignment.questions]
    context_chunks = {
        q.id: {C.normalize_text(chunk) for chunk in re.split(r"\n{2,}", q.context) if chunk.strip()}
        for q in assignment.questions
    }

    # Anchor each question at the first matching cell after the previous anchor.
    anchors: dict[str, int] = {}
    start = 0
    for qid, pnorm in prompts:
        for i in range(start, len(cells)):
            if _matches_prompt(C.source(cells[i]), pnorm):
                anchors[qid] = i
                start = i + 1
                break

    checks = {}
    for i, cell in enumerate(cells):
        m = _CHECK.search(C.source(cell))
        if m:
            checks.setdefault(m.group(1), i)

    anchor_positions = sorted(anchors.values())
    out: dict[str, Response] = {}
    ids = [q.id for q in assignment.questions]
    for k, qid in enumerate(ids):
        if qid not in anchors:
            continue
        begin = anchors[qid] + 1
        end = next((p for p in anchor_positions if p > anchors[qid]), len(cells))
        if qid in checks and begin <= checks[qid] < end:
            end = checks[qid]
        next_ctx = context_chunks.get(ids[k + 1], set()) if k + 1 < len(ids) else set()
        next_ctx_text = C.normalize_text(assignment.questions[k + 1].context) if k + 1 < len(ids) else ""
        texts, outs = [], []
        for cell in cells[begin:end]:
            src = C.source(cell)
            if _CHECK.search(src) or not _OTTER_COMMENT.sub("", src).strip():
                continue
            nsrc = C.normalize_text(src)
            if nsrc and (nsrc in next_ctx or (next_ctx_text and nsrc in next_ctx_text)):
                break  # reached the next question's lead-in material
            texts.append(src)
            if C.cell_type(cell) == "code":
                outs.append(C.outputs(cell))
        out[qid] = Response(question_id=qid, text="\n".join(texts).strip("\n"),
                            outputs=C.merge_outputs(outs))
    return out
