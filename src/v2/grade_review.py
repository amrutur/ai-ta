"""Grade review: staff changes, AI reruns, release snapshots (ARCHITECTURE §9.6).

A grade (``submission.grade``) is the *live* grade that staff work on. Each
question's entry holds the marks and feedback that count. When staff change
a question that the AI grader marked, the AI's own result moves to
``entry.ai`` and ``entry.override`` records who changed it, when and why;
clearing the override brings the AI result back. A rerun of the AI grader
updates ``entry.ai`` underneath an override and leaves the override in place
unless the run is told to replace overrides.

Students never see the live grade. Releasing copies it into
``grade.published``, which is what the student, the panels and the LMS read.
Later changes stay with staff until the instructor releases again; a grade
whose live state differs from its published copy is "changed since release".

Every change is appended to the submission's ``grade_audit`` subcollection
(who, when, question, old and new marks and feedback, source, reason) and
logged as a ``grade_change`` interaction event.
"""

from __future__ import annotations

import copy

from fastapi import HTTPException

from platform_config import get as cfg
from v2 import schedule, usage
from v2.store import Store, utcnow

AI_KEYS = ("marks", "feedback", "model", "error")
STUDENT_Q_KEYS = ("marks", "max", "feedback")


def regrade_limit(course: dict) -> int:
    """Regrade requests a student may make per question (0: off)."""
    n = course.get("regrade_requests_per_question")
    return cfg().grading.regrade_requests_per_question if n is None else int(n)


def _num(x) -> float:
    return float(x or 0)


def recompute(grade: dict) -> dict:
    """Totals and error list from the per-question entries (penalty kept)."""
    qs = grade["questions"]
    raw = round(sum(_num(r.get("marks")) for r in qs.values()), 4)
    p = grade.get("late_penalty_percent") or 0
    grade["raw_total"] = raw
    grade["total"] = schedule.apply_penalty(raw, {"penalty_percent": p})
    grade["errors"] = [qid for qid, r in qs.items() if r.get("error")]
    return grade


def snapshot(grade: dict) -> dict:
    """What a student sees of a grade."""
    return {
        "total": grade["total"], "max": grade["max"],
        "raw_total": grade.get("raw_total", grade["total"]),
        "late_penalty_percent": grade.get("late_penalty_percent") or 0,
        "questions": {qid: {k: r.get(k) for k in STUDENT_Q_KEYS} for qid, r in grade["questions"].items()},
    }


def published(grade: dict | None) -> dict | None:
    """The released view of a grade, or None. Grades released before phase 8b
    have no copy and show their live state."""
    if not grade or not grade.get("released"):
        return None
    return grade.get("published") or snapshot(grade)


def changed_since_release(grade: dict | None) -> bool:
    return bool(grade and grade.get("released") and grade.get("published")
                and grade["published"] != snapshot(grade))


def review_state(grade: dict | None) -> str | None:
    """'changed' (a staff change on some question), 'reviewed' (accepted as
    graded), 'ai' (as the grader left it), or None."""
    if not grade:
        return None
    if any(r.get("override") for r in grade["questions"].values()):
        return "changed"
    return "reviewed" if grade.get("reviewed") else "ai"


def publish(grade: dict) -> dict:
    return {**grade, "released": True, "released_at": utcnow(), "published": snapshot(grade)}


def withdraw(grade: dict) -> dict:
    return {**grade, "released": False, "released_at": None, "published": None}


def keep_release(new: dict, old: dict | None) -> dict:
    """A regraded submission keeps what students were already shown."""
    old = old or {}
    for k in ("released", "released_at", "published"):
        if k in old:
            new[k] = old[k]
    new.setdefault("released", False)
    if old.get("released") and not old.get("published"):   # pre-8b release: pin what was shown
        new["published"] = snapshot(old)
    return new


def _pin(grade: dict) -> None:
    """Before changing a grade released before phase 8b (no copy kept), keep
    what students were shown."""
    if grade.get("released") and not grade.get("published"):
        grade["published"] = snapshot(grade)


def audit_entry(qid: str, old: dict, new: dict, by: str, source: str, reason: str = "") -> dict:
    return {"at": utcnow(), "by": by, "question_id": qid, "source": source, "reason": reason,
            "old": {"marks": old.get("marks"), "feedback": old.get("feedback")},
            "new": {"marks": new.get("marks"), "feedback": new.get("feedback")}}


def change(grade: dict, qid: str, marks: float, feedback: str | None, by: str, source: str,
           reason: str = "", ai_graded: bool = True) -> tuple[dict, dict]:
    """Set one question's marks (and feedback; None keeps it). Returns the new
    grade and the audit entry."""
    grade = copy.deepcopy(grade)
    _pin(grade)
    entry = grade["questions"].get(qid)
    if entry is None:
        raise HTTPException(422, f"No question {qid} in this grade.")
    if marks > _num(entry.get("max")):
        raise HTTPException(422, f"Question {qid} is out of {_num(entry.get('max')):g}.")
    old = dict(entry)
    new = {"marks": float(marks), "max": entry.get("max"),
           "feedback": entry.get("feedback", "") if feedback is None else feedback}
    if ai_graded:
        new["ai"] = entry.get("ai") or {k: entry.get(k) for k in AI_KEYS if k in entry}
        new["override"] = {"by": by, "at": utcnow(), "source": source, "reason": reason}
    else:
        new["model"] = None
        new["changed"] = {"by": by, "at": utcnow(), "source": source, "reason": reason}
    grade["questions"][qid] = new
    grade["changed_at"] = utcnow()
    grade["reviewed"] = {"by": by, "at": utcnow()}
    return recompute(grade), audit_entry(qid, old, new, by, source, reason)


def clear_override(grade: dict, qid: str, by: str) -> tuple[dict, dict]:
    grade = copy.deepcopy(grade)
    _pin(grade)
    entry = grade["questions"].get(qid)
    if entry is None:
        raise HTTPException(422, f"No question {qid} in this grade.")
    if not entry.get("override"):
        raise HTTPException(409, f"Question {qid} has no staff change to undo.")
    ai = entry.get("ai") or {}
    new = {"max": entry.get("max"), **{k: ai.get(k) for k in AI_KEYS if k in ai}}
    new.setdefault("marks", 0.0)
    new.setdefault("feedback", "")
    grade["questions"][qid] = new
    grade["changed_at"] = utcnow()
    return recompute(grade), audit_entry(qid, entry, new, by, "undo")


def merge_rerun(old: dict | None, new: dict, by: str, replace_overrides: bool) -> tuple[dict, list[dict]]:
    """Combine a fresh AI grade with the previous one.

    Questions the run did not grade keep their old entries. A question staff
    changed keeps the change, with the new AI result stored under it, unless
    *replace_overrides*, in which case the AI result wins and the replacement
    is audited.
    """
    audits: list[dict] = []
    if old:
        merged = {}
        for qid, entry in old.get("questions", {}).items():
            merged[qid] = entry
        for qid, ai in new["questions"].items():
            prev = merged.get(qid) or {}
            if prev.get("override") and not replace_overrides:
                merged[qid] = {**prev, "ai": {k: ai.get(k) for k in AI_KEYS if k in ai}}
            else:
                if prev.get("override"):
                    audits.append(audit_entry(qid, prev, ai, by, "ai_replaced"))
                merged[qid] = ai
        new["questions"] = merged
    new["changed_at"] = utcnow()
    return recompute(keep_release(new, old)), audits


async def record(store: Store, course: dict, ch: str, aid: str, student: str, audits: list[dict]) -> None:
    for a in audits:
        await store.add_grade_audit(ch, aid, student, a)
        await store.log_event({"type": "grade_change", "org_id": usage.org_key(course), "course_handle": ch,
                               "assignment_id": aid, "student": student, **a})


async def save(store: Store, course: dict, ch: str, aid: str, student: str, grade: dict,
               audits: list[dict]) -> None:
    """Store a changed grade, mirror it to v1, audit the change."""
    await store.update_submission(ch, aid, student, {
        "grade": grade, "status": "grading_error" if grade.get("errors") else "graded"})
    await store.put_v1_marks(ch, student, aid, {
        "total_marks": grade["total"], "max_marks": grade["max"], "graded_at": grade.get("changed_at") or grade["graded_at"],
        "grader_response": {qid: {"marks": r["marks"], "response": r.get("feedback", "")}
                            for qid, r in grade["questions"].items()},
    })
    await record(store, course, ch, aid, student, audits)
