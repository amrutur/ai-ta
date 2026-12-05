"""Keep v1 working on data created through v2.

v1 endpoints read courses and rubrics from an in-memory cache
(``api_server.courses``) filled at startup. ``api_server`` registers that
dict here when it mounts the v2 router; v2 then updates both Firestore and
the cache, so a course or assignment created via v2 is usable by v1
``/assist`` and ``/eval`` without a restart.

Importing ``api_server`` from here would re-execute it when the server runs
as ``__main__``, so the cache is injected instead.
"""

from __future__ import annotations

from aita_format import Assignment

v1_course_cache: dict | None = None


def register_v1_cache(cache: dict) -> None:
    global v1_course_cache
    v1_course_cache = cache


def cache_course(ch: str, course: dict) -> None:
    if v1_course_cache is None:
        return
    entry = v1_course_cache.setdefault(ch, {})
    entry.update(course)
    entry.setdefault("isactive_tutor", True)
    entry.setdefault("student_rate_limit", None)
    entry.setdefault("student_rate_limit_window", None)


def cache_notebook(ch: str, nb_id: str, data: dict) -> None:
    if v1_course_cache is not None and ch in v1_course_cache:
        v1_course_cache[ch][nb_id] = data


def v1_rubric(assignment: Assignment, active: bool) -> dict:
    """The v1 q&a rubric document shape (see database.save_rubric)."""
    return {
        "assignment_type": "q&a",
        "submission_type": "colab",
        "max_marks": assignment.total_points,
        "context": {q.id: q.context for q in assignment.questions},
        "questions": {q.id: {"question": q.prompt, "marks": q.points} for q in assignment.questions},
        "answers": {q.id: [{"percent": c.percent, "component": c.text} for c in q.rubric]
                    for q in assignment.questions},
        "outputs": {q.id: q.outputs.to_v1() for q in assignment.questions},
        "isactive_eval": active,
        "source": "v2",
        "format": assignment.format,
    }
