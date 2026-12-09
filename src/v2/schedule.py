"""Assignment kinds and dates (phase 8d, ARCHITECTURE §9.4).

An assignment document may carry:

* ``kind``: ``lab`` (the default, also for older assignments), ``quiz``,
  ``practice`` or ``project``. A quiz has the tutor off by default; practice
  is not graded; a project has no notebook and is marked by staff part by
  part (``v2.project``).
* ``tutor``: whether AI-TA's tutor answers students on this assignment. When
  absent it follows the kind. The course switch (``isactive_tutor``) still
  turns the tutor off everywhere.
* ``open_at`` / ``due_at``: aware datetimes or absent. Before ``open_at``
  students cannot get the questions, the notebook or the tutor, or submit.
* ``late_policy``: ``{"mode": "accept" | "refuse" | "penalty",
  "penalty_percent_per_day": float, "cutoff_days": float | None}``. Late
  submissions are recorded with how late they were; under ``penalty`` the
  grade loses that percentage per started day, and after ``cutoff_days``
  submissions are refused.
* ``extensions``: ``{email: due_at}``, a per-student due date that replaces
  ``due_at`` for that student.

Staff are never held to the dates. Turning the tutor off only stops AI-TA's
tutor, so a quiz that must be done without any AI needs invigilation.
"""

from __future__ import annotations

import datetime as dt
import math

from fastapi import HTTPException

from v2.store import utcnow

KINDS = ("lab", "quiz", "practice", "project")
LATE_MODES = ("accept", "refuse", "penalty")
DEFAULT_LATE = {"mode": "accept", "penalty_percent_per_day": 0.0, "cutoff_days": None}
DAY_S = 86400


def kind(doc: dict) -> str:
    k = doc.get("kind")
    return k if k in KINDS else "lab"


def default_tutor(k: str) -> bool:
    return k != "quiz"


def tutor_on(doc: dict) -> bool:
    t = doc.get("tutor")
    return default_tutor(kind(doc)) if t is None else bool(t)


def graded(doc: dict) -> bool:
    return kind(doc) != "practice"


def is_project(doc: dict) -> bool:
    return kind(doc) == "project"


def late_policy(doc: dict) -> dict:
    return {**DEFAULT_LATE, **(doc.get("late_policy") or {})}


def aware(t) -> dt.datetime | None:
    if t is None:
        return None
    if isinstance(t, str):
        t = dt.datetime.fromisoformat(t.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=dt.UTC)


def open_at(doc: dict) -> dt.datetime | None:
    return aware(doc.get("open_at"))


def due_for(doc: dict, email: str | None) -> dt.datetime | None:
    """The student's due date: their extension if they have one, else the assignment's."""
    ext = (doc.get("extensions") or {}).get(email or "")
    return aware(ext) if ext else aware(doc.get("due_at"))


def is_open(doc: dict, now: dt.datetime | None = None) -> bool:
    o = open_at(doc)
    return o is None or (now or utcnow()) >= o


def _when(t: dt.datetime) -> str:
    return t.astimezone(dt.UTC).strftime("%d %b %Y, %H:%M UTC")


def check_open(doc: dict, staff: bool) -> None:
    """403 for a student before the open date."""
    if not staff and not is_open(doc):
        raise HTTPException(403, f"This assignment opens on {_when(open_at(doc))}.")


def check_tutor(doc: dict, staff: bool) -> None:
    if not staff and not tutor_on(doc):
        what = {"quiz": "this quiz", "project": "this project"}.get(kind(doc), "this assignment")
        raise HTTPException(403, f"The tutor is off for {what}. Work on it on your own.")


def penalty_percent(policy: dict, late_s: float) -> float:
    if policy["mode"] != "penalty" or late_s <= 0:
        return 0.0
    days = math.ceil(late_s / DAY_S)
    return min(100.0, days * float(policy.get("penalty_percent_per_day") or 0))


def lateness(doc: dict, email: str, at: dt.datetime | None = None) -> dict | None:
    """None when on time; else ``{"late_by_s", "penalty_percent", "due_at"}``.
    Raises 403 when the policy refuses the submission."""
    due = due_for(doc, email)
    at = at or utcnow()
    if due is None or at <= due:
        return None
    late_s = (at - due).total_seconds()
    policy = late_policy(doc)
    if policy["mode"] == "refuse":
        raise HTTPException(403, f"The due date ({_when(due)}) has passed, and this assignment does not "
                                 "take late submissions. Ask the instructor for an extension.")
    cutoff = policy.get("cutoff_days")
    if cutoff is not None and late_s > float(cutoff) * DAY_S:
        raise HTTPException(403, f"The due date ({_when(due)}) has passed, and late submissions closed "
                                 f"{float(cutoff):g} day(s) after it. Ask the instructor for an extension.")
    return {"late_by_s": int(late_s), "penalty_percent": penalty_percent(policy, late_s), "due_at": due}


def apply_penalty(total: float, late: dict | None) -> float:
    p = (late or {}).get("penalty_percent") or 0
    return round(total * (1 - p / 100), 4) if p else total


def view(doc: dict, email: str | None = None) -> dict:
    """The schedule fields every reader of an assignment sees."""
    out = {"kind": kind(doc), "tutor": tutor_on(doc), "graded": graded(doc),
           "open_at": open_at(doc), "due_at": aware(doc.get("due_at")),
           "late_policy": late_policy(doc), "is_open": is_open(doc)}
    if email is not None:
        out["my_due_at"] = due_for(doc, email)
    return out
