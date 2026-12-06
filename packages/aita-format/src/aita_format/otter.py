"""Otter-Grader assignment format (``otter assign`` source notebooks).

Delimiters are raw cells, or markdown cells holding a fenced ```otter block::

    # ASSIGNMENT CONFIG        (YAML; optional, skipped)
    # BEGIN QUESTION           (YAML: name, points, manual, ...)
      <prompt markdown cells>
      # BEGIN SOLUTION / # END SOLUTION    (cells between = solution)
      # BEGIN PROMPT / # END PROMPT        (student placeholder; skipped)
      <code cells with "# SOLUTION" lines or "# BEGIN SOLUTION" blocks>
      # BEGIN TESTS / # END TESTS          (cells between = tests)
    # END QUESTION

Released *student* notebooks no longer contain these delimiters, so student
answers are located with :mod:`aita_format.align` against the instructor
``Assignment`` (prompts + ``grader.check("q1")`` cells).
"""

from __future__ import annotations

import re

import yaml

from . import cells as C
from .model import EPILOGUE, PREAMBLE, Assignment, Question, RubricComponent

_FENCE = re.compile(r"^\s*```otter\s*\n(.*?)\n\s*```\s*$", re.DOTALL)
_DELIM = re.compile(r"^\s*#\s*(BEGIN|END)\s+(QUESTION|SOLUTION|TESTS|PROMPT)\b(.*)$", re.DOTALL)
_ASSIGNMENT_CONFIG = re.compile(r"^\s*#\s*ASSIGNMENT CONFIG\b")
_SOLUTION_LINE = re.compile(r"#\s*SOLUTION\s*(NO PROMPT)?\s*$")
_IGNORE_LINE = re.compile(r"#\s*IGNORE\s*$")


def _directive_text(cell) -> str | None:
    """Return the otter directive text of a delimiter cell, else None."""
    text = C.source(cell)
    if C.cell_type(cell) == "markdown":
        m = _FENCE.match(text)
        if not m:
            return None
        text = m.group(1)
    elif C.cell_type(cell) != "raw":
        return None
    if _DELIM.match(text) or _ASSIGNMENT_CONFIG.match(text):
        return text
    return None


def looks_like(nb) -> bool:
    return any((t := _directive_text(c)) and "BEGIN QUESTION" in t for c in C.cells(nb))


def _points(cfg: dict) -> float:
    p = cfg.get("points", 0)
    if isinstance(p, (list, tuple)):
        return float(sum(float(x or 0) for x in p))
    if isinstance(p, dict):
        return float(p.get("each", 0)) or float(sum(float(v or 0) for v in p.values() if isinstance(v, (int, float))))
    return float(p or 0)


def _solution_from_code(src: str) -> str:
    """Keep the instructor's solution code, dropping otter line markers."""
    lines = []
    for line in src.splitlines():
        if _IGNORE_LINE.search(line):
            continue
        if re.match(r"^\s*#\s*(BEGIN|END)\s+SOLUTION\b", line):
            continue
        lines.append(_SOLUTION_LINE.sub("", line).rstrip())
    return "\n".join(lines).strip("\n")


def read(nb, tags: dict | None = None) -> Assignment:
    """Parse questions. If *tags* is given, fill ``{cell_index: (item_id, role)}``."""
    questions: list[Question] = []
    pending_context: list[str] = []
    pending_idx: list[int] = []
    preamble: str | None = None
    q: Question | None = None
    region = "prompt"  # within a question: prompt | solution | tests | student_prompt
    solution_cells: list[str] = []
    outputs = []

    def tag(i: int, item: str, role: str) -> None:
        if tags is not None:
            tags[i] = (item, role)

    for idx, cell in enumerate(C.cells(nb)):
        d = _directive_text(cell)
        if d is not None:
            tag(idx, q.id if q is not None else PREAMBLE, "marker")
            if _ASSIGNMENT_CONFIG.match(d):
                continue
            m = _DELIM.match(d)
            kind, what, rest = m.group(1), m.group(2), m.group(3)
            if what == "QUESTION" and kind == "BEGIN":
                cfg = yaml.safe_load(rest) or {}
                if not isinstance(cfg, dict) or "name" not in cfg:
                    raise ValueError("Otter BEGIN QUESTION cell must define 'name'")
                ctx = "".join(pending_context)
                for ci in pending_idx:
                    tag(ci, PREAMBLE if preamble is None else str(cfg["name"]),
                        "instruction" if preamble is None else "context")
                tag(idx, str(cfg["name"]), "marker")
                if preamble is None:
                    preamble, ctx = ctx, ""
                q = Question(id=str(cfg["name"]), points=_points(cfg), prompt="", context=ctx,
                             kind="written" if cfg.get("manual") else "code",
                             objectives=[str(o) for o in (cfg.get("objectives") or [])])
                pending_context, pending_idx, region, solution_cells, outputs = [], [], "prompt", [], []
            elif what == "QUESTION" and kind == "END" and q is not None:
                q.response = "\n".join(s for s in solution_cells if s).strip("\n")
                q.outputs = C.merge_outputs(outputs)
                q.rubric = [RubricComponent(100.0, q.response)] if q.response else []
                questions.append(q)
                q = None
            elif q is not None and kind == "BEGIN":
                region = {"SOLUTION": "solution", "TESTS": "tests", "PROMPT": "student_prompt"}[what]
            elif q is not None and kind == "END":
                region = "after"
            continue

        if q is None:
            pending_context.append(C.source(cell))
            pending_idx.append(idx)
            continue
        src = C.source(cell)
        tag(idx, q.id, "answer")
        if region == "tests":
            tag(idx, q.id, "test")
            q.tests.append(src)
        elif region == "student_prompt":
            tag(idx, q.id, "placeholder")  # what the released notebook shows instead of the solution
        elif region == "solution":
            solution_cells.append(src)
            if C.cell_type(cell) == "code":
                outputs.append(C.outputs(cell))
        elif C.cell_type(cell) == "code":
            # Code cells inside a question (outside explicit regions) carry the
            # solution with # SOLUTION / BEGIN SOLUTION markers.
            q.kind = "code"
            solution_cells.append(_solution_from_code(src))
            outputs.append(C.outputs(cell))
        elif region == "prompt":
            tag(idx, q.id, "prompt")
            q.prompt += src
        else:
            solution_cells.append(src)

    for ci in pending_idx:
        tag(ci, EPILOGUE, "instruction")
    return Assignment(format="otter", questions=questions, preamble=preamble or "")
