"""Authoring help for instructors (phase 7 step 3, ARCHITECTURE §8.1, author mode).

    POST /v2/courses/{ch}/authoring/check     how AI-TA reads a notebook: format, questions, warnings
    POST /v2/courses/{ch}/authoring/preview   the notebook students would get, without solutions
    POST /v2/courses/{ch}/authoring/assist    the AI assistant: draft new cells, or check the rubric

None of these store anything; uploading stays ``POST …/assignments``. The
assistant's calls are billed to the course as ``purpose: authoring`` on the
``instructor`` model chain. Drafted cells come back to the client, which
inserts them only when the instructor accepts; the server first checks that
the notebook with the draft inserted still parses.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Literal

from aita_format import Assignment, FormatError, detect_format, read_assignment, release, trim_notebook
from aita_format.cells import unwrap
from aita_format.items import segment
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from v2 import schedule, usage
from v2.authz import CourseAccess, Principal, current_principal, get_store, require_course_role
from v2.llm import LLM, Message, get_llm
from v2.routes_assignments import _warnings
from v2.store import Store

router = APIRouter(prefix="/courses/{course_handle}/authoring", tags=["v2 authoring"])

_FORMATS = Literal["nbgrader", "otter", "legacy"]
AUTHOR_KEY = "aita_author"      # the instructor notebook's link to its course (never released)
OUTLINE_CHARS = 80_000
CELL_CHARS = 4_000
MAX_DRAFT_CELLS = 30


class AuthorNotebook(BaseModel):
    notebook: dict[str, Any]
    format: _FORMATS | None = None
    assignment_id: str | None = Field(default=None, max_length=100)


class AuthorAssist(BaseModel):
    task: Literal["draft", "check"]
    notebook: dict[str, Any]
    format: _FORMATS | None = None
    cell_index: int | None = Field(default=None, ge=0, description="The selected cell; drafts go after it")
    instruction: str = Field(default="", max_length=4000)


# ---------------------------------------------------------------------------
# Reading the notebook
# ---------------------------------------------------------------------------

def _clean(nb: dict) -> dict:
    nb = trim_notebook(unwrap(nb), max_image_bytes=0)
    (nb.get("metadata") or {}).pop(AUTHOR_KEY, None)
    return nb


def _format(nb: dict, asked: str | None) -> str:
    return asked or detect_format(nb) or "legacy"


def _parse(nb: dict, fmt: str) -> Assignment:
    try:
        return read_assignment(nb, format=fmt)
    except FormatError as e:
        raise HTTPException(422, str(e)) from None
    except Exception as e:  # noqa: BLE001
        raise HTTPException(422, f"Could not read the notebook: {type(e).__name__}: {e}") from None


_MARKS_OUTSIDE = re.compile(r"^\s*\*\*\s*[qQ]\s*(\d+)\s*\*\*\s*:?\s*\(?\s*(\d+(?:\.\d+)?)")


def format_warnings(nb: dict, fmt: str) -> list[str]:
    """Mistakes the format reader accepts silently."""
    out = []
    if fmt == "legacy":
        for c in nb.get("cells") or []:
            src = c.get("source", "")
            m = _MARKS_OUTSIDE.match("".join(src) if isinstance(src, list) else str(src))
            if m:
                out.append(f"Q{m.group(1)}: the marks are outside the bold, so it counts as 10 marks. "
                           f"Write **Q{m.group(1)} ({m.group(2)})**.")
    return out


def _questions(a: Assignment) -> list[dict]:
    return [{"id": q.id, "points": q.points, "kind": q.kind, "has_answer": bool(q.response.strip()),
             "rubric_components": len(q.rubric) if len(q.rubric) > 1 else 0, "tests": len(q.tests)}
            for q in a.questions]


@router.post("/check")
async def check(course_handle: str, body: AuthorNotebook,
                _: CourseAccess = Depends(require_course_role("instructor")),
                store: Store = Depends(get_store)):
    nb = _clean(body.notebook)
    fmt = _format(nb, body.format)
    detected = detect_format(nb)
    if detected is None and body.format is None:
        return {"format": None, "questions": [], "total_points": 0,
                "warnings": ["No questions found. Mark them in the AI-TA format (**Q1 (5)** … ##Ans), "
                             "nbgrader or Otter, or ask the assistant to draft one."], "existing": None}
    a = _parse(nb, fmt)
    existing = None
    if body.assignment_id:
        doc = await store.get_assignment(course_handle, body.assignment_id)
        if doc is not None:
            existing = {"title": doc.get("title"), "version": doc.get("version"), "status": doc.get("status"),
                        "kind": schedule.kind(doc)}
    warnings = format_warnings(nb, a.format) + _warnings(a)
    if not a.questions:
        warnings.insert(0, "No questions found.")
    if existing and existing["kind"] == "project":
        warnings.insert(0, f"'{body.assignment_id}' is a project: choose another assignment id.")
    return {"format": a.format, "title": a.title, "questions": _questions(a), "total_points": a.total_points,
            "warnings": warnings, "existing": existing}


@router.post("/preview")
async def preview(course_handle: str, body: AuthorNotebook,
                  _: CourseAccess = Depends(require_course_role("instructor"))):
    """The student notebook built exactly as an upload would, images kept inline."""
    nb = _clean(body.notebook)
    src = trim_notebook(unwrap(body.notebook), max_images=10_000)
    (src.get("metadata") or {}).pop(AUTHOR_KEY, None)
    a = _parse(nb, _format(nb, body.format))
    try:
        student, _segs = release(src, a)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(422, f"Could not build the student notebook: {type(e).__name__}: {e}") from None
    student.setdefault("metadata", {}).setdefault("aita", {})["preview"] = True
    return {"notebook": student, "format": a.format, "questions": len(a.questions)}


# ---------------------------------------------------------------------------
# The assistant
# ---------------------------------------------------------------------------

FORMAT_GUIDE = {
    "legacy": """The notebook uses the AI-TA format.
- A question is a markdown cell whose first line is **Q<n> (<marks>)**, the marks inside the bold, with the question on the next lines:
  **Q3 (5)**
  Explain why ...
  (Written as **Q3** (5), the marks are not read and the question counts as 10.)
  Question numbers must be new (not already used in the notebook).
- The instructor's answer follows in a markdown cell whose first line is ##Ans. For a code question, put ##Ans alone in a markdown cell and the solution code in the code cell(s) after it.
- The rubric goes in the ##Ans cell as components whose percentages add up to exactly 100, each saying what earns that share of the marks:
  ##Ans
  ##40% Names the three translations and three rotations. ##60% Explains that a rigid body has no internal degrees of freedom.
  Text before the first component is ignored by the grader, so put the model answer's key facts inside the components. Without components, the whole answer is the rubric.
- Students receive the notebook with answer regions emptied.""",
    "nbgrader": """The notebook uses nbgrader metadata (set the cell's nbgrader object; leave it out for plain cells).
- The question prompt is a plain markdown cell just before the answer cell.
- A written, manually graded answer: a markdown cell with nbgrader {grade_id: "<new id>", solution: true, grade: true, points: N}; its source is the model answer, which is also the grader's rubric, so end it with a short "Marking:" list of what earns the points.
- An autograded code answer: a code cell with nbgrader {grade_id: "<new id>", solution: true, grade: false} whose solution sits between "### BEGIN SOLUTION" and "### END SOLUTION" lines, followed by a test code cell with nbgrader {grade_id: "<id>-tests", solution: false, grade: true, locked: true, points: N} holding assert statements.
- grade_id values must be new (not already used in the notebook).""",
    "otter": """The notebook uses Otter-Grader delimiters in raw cells.
- A question: a raw cell "# BEGIN QUESTION\\nname: <new id>\\npoints: N", the prompt in markdown cells, a raw cell "# BEGIN SOLUTION", the solution cell(s), a raw cell "# END SOLUTION", optionally a raw cell "# BEGIN TESTS", test code cells (doctest-style or asserts), a raw cell "# END TESTS", and a raw cell "# END QUESTION".
- For a written answer add "manual: true" to the BEGIN QUESTION block; the solution is also the grader's rubric, so end it with a short "Marking:" list of what earns the points.
- Question names must be new (not already used in the notebook).""",
}

DRAFT_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "cells": {"type": "ARRAY", "items": {
            "type": "OBJECT",
            "properties": {
                "cell_type": {"type": "STRING", "enum": ["markdown", "code", "raw"]},
                "source": {"type": "STRING"},
                "nbgrader": {"type": "OBJECT", "properties": {
                    "grade_id": {"type": "STRING"}, "points": {"type": "NUMBER"}, "solution": {"type": "BOOLEAN"},
                    "grade": {"type": "BOOLEAN"}, "locked": {"type": "BOOLEAN"}}},
            },
            "required": ["cell_type", "source"]}},
        "explanation": {"type": "STRING"},
    },
    "required": ["cells", "explanation"],
}


def _system(course: dict, task: str, fmt: str) -> str:
    who = f"the course {course.get('course_name') or ''}" + (f" ({course['course_topics']})" if course.get("course_topics") else "")
    if task == "draft":
        return (f"You help an instructor of {who} write a Jupyter assignment notebook for AI-TA, a tutor and "
                "grader that reads questions, model answers and rubrics from the notebook.\n\n"
                + FORMAT_GUIDE[fmt] + "\n\n"
                "Write only the new cells the instructor asks for; they are inserted after the selected cell. "
                "Don't repeat existing cells. Model answers must be complete and correct. A rubric should let "
                "another grader give the same marks: what earns each share, which partial answers get partial "
                "credit, and common mistakes. Keep the notebook's language, notation and level. "
                "In explanation, say in one or two sentences what you wrote and anything the instructor should check.")
    return (f"You review an assignment notebook that an instructor of {who} wrote for AI-TA, which tutors "
            "students on each question and grades their answers against the rubric with an AI grader.\n\n"
            "For each question, report in Markdown under a heading per question:\n"
            "- ambiguities in the question that could lead to answers the rubric does not expect;\n"
            "- whether the model answer is correct and complete;\n"
            "- rubric gaps: correct alternative answers, partial answers and common mistakes it doesn't cover, "
            "components an AI grader could not apply without guessing;\n"
            "- marks: whether the components add up and the points fit the effort.\n"
            "Give concrete rewrites for what should change. Say so briefly when a question is fine. "
            "Don't rewrite questions that need no change.")


def _outline(nb: dict, selected: int | None, item_of: list[str | None] | None = None) -> str:
    out, used = [], 0
    for i, c in enumerate(nb.get("cells") or []):
        src = c.get("source", "")
        src = "".join(src) if isinstance(src, list) else str(src)
        if len(src) > CELL_CHARS:
            src = src[:CELL_CHARS] + "\n... [truncated]"
        ng = (c.get("metadata") or {}).get("nbgrader")
        tags = [c.get("cell_type", "code")]
        if ng:
            tags.append("nbgrader " + json.dumps({k: ng[k] for k in ("grade_id", "solution", "grade", "points", "locked")
                                                  if k in ng}))
        if item_of and i < len(item_of) and item_of[i]:
            tags.append(f"question {item_of[i]}")
        mark = "  <<< SELECTED" if i == selected else ""
        block = f"[cell {i}: {', '.join(tags)}]{mark}\n{src}"
        used += len(block)
        if used > OUTLINE_CHARS:
            out.append(f"... ({len(nb['cells']) - i} more cells not shown)")
            break
        out.append(block)
    return "\n\n".join(out) or "(the notebook is empty)"


def _items(nb: dict, a: Assignment | None) -> list[str | None] | None:
    if a is None:
        return None
    try:
        return [s.item_id if s.item_id in {q.id for q in a.questions} else None for s in segment(nb, a)]
    except Exception:  # noqa: BLE001
        return None


def _cell(d: dict, fmt: str) -> dict:
    ctype = d.get("cell_type") if d.get("cell_type") in ("markdown", "code", "raw") else "markdown"
    cell: dict = {"cell_type": ctype, "metadata": {}, "source": str(d.get("source") or "")}
    if ctype == "code":
        cell.update(outputs=[], execution_count=None)
    ng = d.get("nbgrader") or {}
    if fmt == "nbgrader" and ng.get("grade_id"):
        meta = {"grade_id": str(ng["grade_id"]), "solution": bool(ng.get("solution")), "grade": bool(ng.get("grade")),
                "locked": bool(ng.get("locked")), "schema_version": 3, "task": False}
        if meta["grade"]:
            meta["points"] = float(ng.get("points") or 0)
        cell["metadata"]["nbgrader"] = meta
    return cell


def _try_insert(nb: dict, cells: list[dict], at: int, fmt: str, before: Assignment | None) -> dict:
    trial = {**nb, "cells": [*nb.get("cells", [])[:at], *cells, *nb.get("cells", [])[at:]]}
    try:
        a = read_assignment(trial, format=fmt)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e) or type(e).__name__, "new_questions": [], "warnings": []}
    old = {q.id for q in (before.questions if before else [])}
    new = [q for q in a.questions if q.id not in old]
    warns = format_warnings({"cells": cells}, fmt) + _warnings(Assignment(format=a.format, questions=new))
    return {"ok": True, "error": None, "new_questions": [{"id": q.id, "points": q.points} for q in new],
            "warnings": warns}


@router.post("/assist")
async def assist(course_handle: str, body: AuthorAssist,
                 _: CourseAccess = Depends(require_course_role("instructor")),
                 principal: Principal = Depends(current_principal),
                 store: Store = Depends(get_store),
                 llm: LLM = Depends(get_llm)):
    course = await store.get_course_cached(course_handle) or {}
    nb = _clean(body.notebook)
    fmt = _format(nb, body.format)
    n = len(nb.get("cells") or [])
    sel = body.cell_index if body.cell_index is not None and body.cell_index < n else None
    try:
        a = read_assignment(nb, format=fmt) if (detect_format(nb) or body.format) else None
        parse_error = None
    except Exception as e:  # noqa: BLE001
        a, parse_error = None, str(e) or type(e).__name__
    item_of = _items(nb, a)

    if body.task == "check":
        if a is None:
            raise HTTPException(422, parse_error or "No questions found to check.")
        findings = _warnings(a)
        focus = item_of[sel] if item_of and sel is not None and sel < len(item_of) else None
        qs = [q for q in a.questions if focus is None or q.id == focus]
        text = "\n\n".join(
            f"Question {q.id} ({q.points:g} points, {q.kind})\n{{Question}} {q.context}\n{q.prompt}\n"
            f"{{Model answer / rubric}} {q.response}\n"
            + ("{Rubric components} " + "; ".join(f"{c.percent:g}%: {c.text.strip()}" for c in q.rubric) + "\n"
               if len(q.rubric) > 1 else "")
            + ("{Tests} " + "\n".join(q.tests) + "\n" if q.tests else "")
            for q in qs)
        ask = (f"{{Assignment}} {a.title}\n{a.preamble[:10_000]}\n\n{text}"
               + (f"\n\n{{The instructor asks}} {body.instruction}" if body.instruction.strip() else ""))
        c = await _generate(llm, store, course, course_handle, principal.email, "check", _system(course, "check", fmt),
                            ask, None)
        return {"task": "check", "format": fmt, "question": focus, "findings": findings, "report": c.text,
                "model": c.model}

    instruction = body.instruction.strip() or "Write the next question, with a model answer and a rubric."
    prompt = (f"{{The notebook so far}}\n{_outline(nb, sel, item_of)}\n\n"
              f"{{Insert after}} {'cell ' + str(sel) if sel is not None else 'the last cell'}\n"
              f"{{The instructor asks}} {instruction}")
    if parse_error:
        prompt += f"\n\n{{Note}} The notebook does not parse yet: {parse_error}"
    c = await _generate(llm, store, course, course_handle, principal.email, "draft", _system(course, "draft", fmt),
                        prompt, DRAFT_SCHEMA)
    try:
        d = json.loads(c.text)
        cells = [_cell(x, fmt) for x in (d.get("cells") or [])[:MAX_DRAFT_CELLS] if isinstance(x, dict)]
    except (ValueError, AttributeError):
        raise HTTPException(502, "The assistant's reply could not be read. Try again.") from None
    if not cells:
        raise HTTPException(502, "The assistant wrote no cells. Try again, or say more about what you want.")
    at = sel + 1 if sel is not None else n
    return {"task": "draft", "format": fmt, "insert_at": at, "cells": cells,
            "explanation": str(d.get("explanation") or ""), "check": _try_insert(nb, cells, at, fmt, a),
            "model": c.model}


async def _generate(llm: LLM, store: Store, course: dict, ch: str, email: str, task: str, system: str,
                    text: str, schema: dict | None):
    try:
        c = await llm.generate("instructor", system, [Message.text("user", text)],
                               preferred=course.get("ai_model") or None, json_schema=schema)
    except Exception as e:  # noqa: BLE001
        logging.error("Authoring %s failed for %s: %s", task, ch, e)
        from agent_service import public_error_message
        raise HTTPException(502, public_error_message(e)) from None
    await usage.record(store, course=course, course_handle=ch, user=email, purpose="authoring",
                       role="instructor", model=c.model, usage=c.usage, task=task)
    return c
