"""Legacy AI-TA markdown-marker format (the v1 Colab client format).

Notebook structure::

    [context cells]
    **Q<n>** [: | (] <marks>        question cell (markdown or code); more question cells may follow
    ##Ans ...                       answer cell; following cells are part of the answer
    ##<p>% text ##<p>% text         optional rubric components inside the answer (instructor)
    **Chat ...                      student/instructor message to the tutor for this question
    ta.show_teaching_assist_button(...)   button cell — ignored

Port of ``colab_grading_client.parse_notebook`` with two deliberate changes:
outputs of *all* code cells in an answer region are merged (v1 kept only the
last one), and malformed rubric percentages raise ``FormatError`` instead of
printing and returning None.
"""

from __future__ import annotations

import re

from . import cells as C
from .model import EPILOGUE, PREAMBLE, Assignment, Outputs, Question, Response, RubricComponent

DEFAULT_MARKS = 10.0

QUESTION_RE = re.compile(r"\s*\*\*\s*[qQ]\s*(\d+)\s*:?\s*\(?(\d+\.\d+|\d+)?.*?\n(.*)", re.DOTALL)
QUESTION_HEAD_RE = re.compile(r"\*\*\s*[qQ]\s*\d+")
ANSWER_RE = re.compile(r"\#\#\s*[aA]ns")
ANSWER_BODY_RE = re.compile(r"\s*\#\#\s*[aA]ns.*?\n(.*)", re.DOTALL)
CHAT_RE = re.compile(r"\*\*\s*[cC]hat.*?(\n.*)", re.DOTALL)
BUTTON_RE = re.compile(r"show_teaching_assist_button\(")
FUNC_DEF_RE = re.compile(r"\s*def")
COMPONENT_SPLIT_RE = re.compile(r"\s*\#\#\s*(\d+)\s*\%\s*")


class FormatError(ValueError):
    pass


def looks_like(nb) -> bool:
    return any(QUESTION_HEAD_RE.search(C.source(c)) for c in C.cells(nb)) and \
        any(ANSWER_RE.search(C.source(c)) for c in C.cells(nb))


def split_rubric(text: str) -> list[RubricComponent]:
    """Split ``##40% foo ##60% bar`` into components (single 100% if unmarked)."""
    parts = COMPONENT_SPLIT_RE.split(text)
    if len(parts) == 1:
        return [RubricComponent(100.0, parts[0])]
    # parts = [prefix, pct1, text1, pct2, text2, ...]. Like v1, text before the
    # first ##n% marker (typically "---" or "(do not delete this cell)") is dropped.
    rest = parts[1:]
    if len(rest) % 2:
        raise FormatError("Missing rubric component text")
    comps = [RubricComponent(float(rest[i]), rest[i + 1]) for i in range(0, len(rest), 2)]
    total = sum(c.percent for c in comps)
    if abs(total - 100.0) > 1e-6:
        raise FormatError(f"Rubric component percentages add up to {total:g}, not 100")
    return comps


def _parse(nb, tags: dict | None = None) -> tuple[list[Question], str]:
    """Parse questions. If *tags* is given, fill ``{cell_index: (item_id, role)}``."""
    CONTEXT, QUESTION, ANSWER, BUTTON = range(4)
    state = CONTEXT
    context = ""
    context_idx: list[int] = []
    preamble = None
    questions: dict[str, Question] = {}
    order: list[str] = []
    answer_outputs: dict[str, list[Outputs]] = {}
    current: Question | None = None

    def tag(i: int, item: str, role: str) -> None:
        if tags is not None:
            tags[i] = (item, role)

    for idx, cell in enumerate(C.cells(nb)):
        text = C.source(cell)
        qm = QUESTION_RE.search(text)
        if qm:
            qid = qm.group(1)
            if qid in questions:
                raise FormatError(f"Question {qid} appears more than once")
            marks = float(qm.group(2)) if qm.group(2) else DEFAULT_MARKS
            for ci in context_idx:
                tag(ci, PREAMBLE if preamble is None else qid, "instruction" if preamble is None else "context")
            context_idx = []
            tag(idx, qid, "prompt")
            if preamble is None:
                preamble = context
            current = Question(id=qid, points=marks, prompt=qm.group(3), context=context,
                               objectives=C.objectives(cell))
            questions[qid] = current
            order.append(qid)
            answer_outputs[qid] = []
            context = ""
            state = QUESTION
            continue

        if ANSWER_RE.search(text):
            am = ANSWER_BODY_RE.search(text)
            body = am.group(1) if am else ""
            if state == QUESTION and current is not None:
                tag(idx, current.id, "answer")
                current.response = body
                if C.cell_type(cell) == "code":
                    current.kind = "code"
                    answer_outputs[current.id].append(C.outputs(cell))
                state = ANSWER
            else:
                state = CONTEXT  # answer marker with no open question: ignore
                context_idx.append(idx)
            continue

        cm = CHAT_RE.search(text)
        if cm:
            if current is not None:
                tag(idx, current.id, "chat")
                for ci in context_idx:
                    tag(ci, current.id, "context")
                context_idx = []
                current.chat = cm.group(1).strip()
                if context:
                    # Instructor notebooks: context cells directly before a chat
                    # belong to the preceding question.
                    current.context = (current.context + context) if current.context else context
                    context = ""
            state = BUTTON
            continue

        if BUTTON_RE.search(text) and not FUNC_DEF_RE.search(text):
            tag(idx, current.id if current is not None else PREAMBLE, "marker")
            state = CONTEXT
            continue

        if state == CONTEXT:
            context += text
            context_idx.append(idx)
        elif state == QUESTION and current is not None:
            tag(idx, current.id, "prompt")
            current.prompt += text
        elif state == ANSWER and current is not None:
            tag(idx, current.id, "answer")
            current.response += text
            if C.cell_type(cell) == "code":
                current.kind = "code"
                answer_outputs[current.id].append(C.outputs(cell))
        elif state == BUTTON:
            state = CONTEXT
            context = text
            context_idx = [idx]

    for ci in context_idx:
        tag(ci, EPILOGUE if preamble is not None else PREAMBLE, "instruction")
    for qid in order:
        questions[qid].outputs = C.merge_outputs(answer_outputs[qid])
    return [questions[q] for q in order], preamble or ""


def read(nb) -> Assignment:
    qs, preamble = _parse(nb)
    for q in qs:
        q.rubric = split_rubric(q.response)
    title = ""
    first = C.cells(nb)[0] if C.cells(nb) else None
    if first is not None and C.cell_type(first) == "markdown":
        title = C.source(first).strip().splitlines()[0].strip("*# ") if C.source(first).strip() else ""
    return Assignment(format="legacy", questions=qs, title=title, preamble=preamble)


def responses(nb) -> dict[str, Response]:
    qs, _ = _parse(nb)
    return {q.id: Response(question_id=q.id, text=q.response, outputs=q.outputs, chat=q.chat) for q in qs}
