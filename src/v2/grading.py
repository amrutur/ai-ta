"""Rubric grading of a submitted notebook (ARCHITECTURE §9.3).

Uses the existing q&a scoring prompt (``agent.SCORING_QA_PROMPT`` or the
course's ``scoring_qa_prompt`` override) and the same prompt layout and
"total marks" parsing as v1 ``score_question``, but calls the model through
the v2 LLM seam so that the call is recorded in the usage ledger and
fails over along the "scoring" chain.
"""

from __future__ import annotations

import asyncio
import logging
import re

from aita_format import Assignment, Question

from platform_config import get as cfg
from v2 import usage
from v2.llm import LLM, Retriever
from v2.store import Store, utcnow

_MARKS = re.compile(r"total\s+marks\D+(\d+\.?\d*)", re.IGNORECASE)


def _cut(s: str, n: int | None = None) -> str:
    n = n or cfg().grading.field_chars
    return s if len(s) <= n else s[:n] + "\n... [truncated]"


def scoring_system(course: dict) -> str:
    from agent import SCORING_QA_PROMPT, format_prompt
    template = course.get("scoring_qa_prompt") or SCORING_QA_PROMPT
    return format_prompt(template, course.get("course_name", ""), course.get("course_topics", ""))


def rubric_for_scoring(q: Question) -> str:
    """v1 layout: '(marks) component' per rubric component, in absolute marks."""
    if q.rubric:
        return " ".join(f"({c.percent / 100.0 * q.points:g}) {c.text.strip()}" for c in q.rubric)
    text = f"({q.points:g}) {q.response.strip()}"
    if q.tests:
        text += " {Autograder tests, for reference:} " + "\n".join(q.tests)
    return text


def scoring_prompt(q: Question, answer: dict, rag: str = "") -> str:
    p = ""
    if rag:
        p += "{Relevant course material:}" + _cut(rag, 20_000) + " "
    p += "{The assignment question is:}" + _cut(q.prompt) + "."
    p += "{The scoring rubric is:}" + _cut(rubric_for_scoring(q)) + "."
    p += "{The student's answer is: }" + _cut(answer.get("text", ""))
    out = "\n".join(x for x in (answer.get("outputs_text", ""), answer.get("outputs_error", "")) if x)
    if out:
        p += " {The student's code output is:} " + _cut(out, 20_000)
    if answer.get("results_json"):
        p += " {The student's cell results are:} " + _cut(answer["results_json"], 20_000)
    return p + "."


def parse_marks(text: str, max_marks: float) -> float:
    m = _MARKS.search(text or "")
    if not m:
        raise ValueError("the grader's reply has no 'total marks' line")
    return min(max(float(m.group(1)), 0.0), max_marks)


async def grade_question(llm: LLM, retriever: Retriever, store: Store, course: dict, ch: str,
                         student: str, q: Question, answer: dict | None) -> dict:
    if not answer or not (answer.get("text", "").strip() or answer.get("outputs_text", "").strip()
                          or answer.get("results_json")):
        return {"marks": 0.0, "max": q.points, "feedback": "No answer submitted.", "model": None}
    try:
        from v2.llm import Message
        rag = await retriever(ch, q.prompt)
        c = await llm.generate("scoring", scoring_system(course),
                               [Message.text("user", scoring_prompt(q, answer, rag))],
                               preferred=course.get("ai_model") or None)
        await usage.record(store, course=course, course_handle=ch, user=student, purpose="grading",
                           role="scoring", model=c.model, usage=c.usage, question_id=q.id)
        return {"marks": parse_marks(c.text, q.points), "max": q.points, "feedback": c.text, "model": c.model}
    except Exception as e:  # noqa: BLE001
        logging.error("Grading failed %s %s Q%s: %s", ch, student, q.id, e)
        from agent_service import public_error_message
        return {"marks": 0.0, "max": q.points, "feedback": "", "model": None,
                "error": public_error_message(e)}


async def grade_submission(llm: LLM, retriever: Retriever, store: Store, course: dict, ch: str,
                           aid: str, assignment: Assignment, submission: dict, grader: str,
                           questions: list[str] | None = None, replace_overrides: bool = False) -> dict:
    """Grade every question (or only *questions*), merge with the previous
    grade (staff changes survive unless *replace_overrides*), store the
    result, mirror it to v1, log the event."""
    from v2 import grade_review
    student = submission["student"]
    answers = submission.get("responses") or {}
    old = submission.get("grade")
    if old and old.get("attempt") != submission.get("attempt", 1):
        # A new attempt is graded whole: staff changes were for the old answers.
        old = {k: v for k, v in old.items() if k in ("released", "released_at", "published")} | {"questions": {}}
    if not (old and old.get("questions")):
        questions = None
    todo = [q for q in assignment.questions if questions is None or q.id in questions]
    results = await asyncio.gather(*(
        grade_question(llm, retriever, store, course, ch, student, q, answers.get(q.id)) for q in todo))
    per_q = {q.id: r for q, r in zip(todo, results, strict=True)}
    now = utcnow()
    late = submission.get("late")
    grade = {
        "max": assignment.total_points, "late_penalty_percent": (late or {}).get("penalty_percent") or 0,
        "questions": per_q, "graded_at": now, "graded_by": grader,
        "attempt": submission.get("attempt", 1), "released": False,
    }
    grade, audits = grade_review.merge_rerun(old, grade, grader, replace_overrides)
    # Drop entries for questions no longer in the assignment, keep its order.
    grade["questions"] = {q.id: grade["questions"][q.id] for q in assignment.questions if q.id in grade["questions"]}
    grade = grade_review.recompute(grade)
    errors = grade["errors"]
    await grade_review.save(store, course, ch, aid, student, grade, audits)
    await store.log_event({
        "type": "grade", "org_id": usage.org_key(course), "course_handle": ch, "assignment_id": aid,
        "student": student, "attempt": grade["attempt"], "total": grade["total"], "max": grade["max"],
        "questions": {qid: {"marks": r["marks"], "max": r["max"]} for qid, r in per_q.items()},
        "errors": errors, "graded_by": grader,
    })
    return grade
