"""nbgrader cell-metadata format (schema v3; v1/v2 read too).

Cells carry ``metadata.nbgrader = {grade, solution, locked, task, grade_id,
points, schema_version, ...}``. Question shapes we recognise:

* manually graded answer: ``solution=True, grade=True, points=N``
* autograded answer: ``solution=True, grade=False`` followed by one or more
  test cells ``grade=True, solution=False`` (points live on the tests)
* task: ``task=True, points=N``; the answer is the following plain cells

The question prompt is the nearest preceding markdown cell that is not
itself an nbgrader answer/test cell; earlier plain cells are its context.
Solution delimiters (``### BEGIN SOLUTION`` / ``### END SOLUTION``) and
student placeholders (``YOUR ANSWER HERE``, ``raise NotImplementedError()``)
are stripped from responses.
"""

from __future__ import annotations

import re

from . import cells as C
from .model import EPILOGUE, PREAMBLE, Assignment, Outputs, Question, Response

_BEGIN_END = re.compile(r"^[ \t]*#{2,3}[ \t]*(BEGIN|END)[ \t]+(SOLUTION|HIDDEN TESTS)[ \t]*$", re.MULTILINE)
_PLACEHOLDERS = re.compile(
    r"^[ \t]*(#[ \t]*YOUR CODE HERE|YOUR ANSWER HERE|raise NotImplementedError\(\))[ \t]*$",
    re.MULTILINE,
)


def meta(cell) -> dict:
    return (cell.get("metadata") or {}).get("nbgrader") or {}


def looks_like(nb) -> bool:
    return any(meta(c).get("grade_id") for c in C.cells(nb))


def clean_response(text: str) -> str:
    text = _BEGIN_END.sub("", text)
    text = _PLACEHOLDERS.sub("", text)
    return text.strip("\n")


def _is_answer(m: dict) -> bool:
    return bool(m.get("solution"))


def _is_test(m: dict) -> bool:
    return bool(m.get("grade")) and not m.get("solution") and not m.get("task")


def _is_task(m: dict) -> bool:
    return bool(m.get("task"))


def _parse(nb, tags: dict | None = None) -> tuple[list[Question], str]:
    """Parse questions. If *tags* is given, fill ``{cell_index: (item_id, role)}``."""
    questions: list[Question] = []
    pending: list[dict] = []  # plain cells since the previous question
    pending_idx: list[int] = []
    preamble = None
    current: Question | None = None
    current_is_task = False
    task_outputs: list[Outputs] = []

    def tag(i: int, item: str, role: str) -> None:
        if tags is not None:
            tags[i] = (item, role)

    def start_question(cell, m, prompt_from_pending=True) -> Question:
        nonlocal pending, pending_idx, preamble
        prompt, context = "", ""
        md_idx = None
        if prompt_from_pending:
            md_idx = max((i for i, c in enumerate(pending) if C.cell_type(c) == "markdown"), default=None)
            if md_idx is not None:
                prompt = C.source(pending[md_idx])
                context = "".join(C.source(c) for c in pending[:md_idx])
            else:
                context = "".join(C.source(c) for c in pending)
        first = preamble is None
        qid = str(m.get("grade_id"))
        for j, ci in enumerate(pending_idx):
            if j == md_idx:
                tag(ci, qid, "prompt")
            elif first and (md_idx is None or j < md_idx):
                tag(ci, PREAMBLE, "instruction")
            else:
                tag(ci, qid, "context")
        if preamble is None:
            preamble = context
            context = ""
        pending, pending_idx = [], []
        return Question(
            objectives=C.objectives(cell),
            id=str(m.get("grade_id")),
            points=float(m.get("points") or 0) if m.get("grade") or m.get("task") else 0.0,
            prompt=prompt,
            context=context,
        )

    for idx, cell in enumerate(C.cells(nb)):
        m = meta(cell)
        if m and _is_task(m):
            if current_is_task and current is not None:
                current.outputs = C.merge_outputs(task_outputs)
            current = start_question(cell, m, prompt_from_pending=False)
            tag(idx, current.id, "prompt")
            current.prompt = C.source(cell)
            current.context = "".join(C.source(c) for c in pending)
            questions.append(current)
            current_is_task, task_outputs = True, []
            continue
        if m and _is_answer(m):
            if current_is_task and current is not None:
                current.outputs = C.merge_outputs(task_outputs)
            current_is_task = False
            current = start_question(cell, m)
            tag(idx, current.id, "answer")
            current.kind = "code" if C.cell_type(cell) == "code" else "written"
            current.response = clean_response(C.source(cell))
            current.outputs = C.outputs(cell)
            questions.append(current)
            continue
        if m and _is_test(m):
            if current is not None and not current_is_task:
                tag(idx, current.id, "test")
                current.tests.append(C.source(cell))
                current.points += float(m.get("points") or 0)
            elif current is None:
                # Test with no preceding answer cell: treat as a standalone question.
                current = start_question(cell, m)
                tag(idx, current.id, "test")
                current.kind = "code"
                current.tests.append(C.source(cell))
                questions.append(current)
            continue
        # Plain (or merely locked) cell.
        if current_is_task and current is not None:
            if C.cell_type(cell) == "markdown" and C.source(cell).lstrip().startswith("#"):
                # A new heading ends the task's answer region.
                current.outputs = C.merge_outputs(task_outputs)
                current_is_task = False
                pending.append(cell)
                pending_idx.append(idx)
                continue
            tag(idx, current.id, "answer")
            current.response += C.source(cell) + "\n"
            if C.cell_type(cell) == "code":
                current.kind = "code"
                task_outputs.append(C.outputs(cell))
            continue
        pending.append(cell)
        pending_idx.append(idx)

    for ci in pending_idx:  # material after the last question
        tag(ci, EPILOGUE, "instruction")
    if current_is_task and current is not None:
        current.outputs = C.merge_outputs(task_outputs)
    for q in questions:
        q.response = clean_response(q.response)
    return questions, preamble or ""


def read(nb) -> Assignment:
    qs, preamble = _parse(nb)
    # nbgrader solutions are not split into weighted components; one 100%
    # component per question (instructors can refine on the dashboard).
    from .model import RubricComponent
    for q in qs:
        q.rubric = [RubricComponent(100.0, q.response)] if q.response else []
    return Assignment(format="nbgrader", questions=qs, preamble=preamble)


def responses(nb) -> dict[str, Response]:
    qs, _ = _parse(nb)
    return {q.id: Response(question_id=q.id, text=q.response, outputs=q.outputs) for q in qs}
