"""The assignment's kind and dates as one line for the panels (AI-TA phase 8d)."""

from __future__ import annotations

import datetime as dt

_LATE = {"accept": "Late work is accepted and marked late.", "refuse": "Late work is not accepted."}


def _local(iso: str | None) -> str:
    if not iso:
        return ""
    t = dt.datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone()
    return f"{t:%d %b %Y, %H:%M} {t.tzname() or ''}".strip()


_ROLE = {"instructor": "an instructor", "ta": "a TA"}


def staff_note(a: dict) -> str:
    """A warning for course staff working in a student notebook; empty for students."""
    who = _ROLE.get(a.get("your_role") or "")
    if not who:
        return ""
    return (f"You are signed in as {who} of this course. What you submit is a staff test: it can be graded, "
            "but it is never released or counted with the students. To work as a student, sign out and "
            "sign in with a student account.")


def note(a: dict) -> str:
    """For example "Quiz: the tutor is off. Due 20 Jan 2027, 23:59 IST. Late work is not accepted."
    Empty for a lab with no dates."""
    parts = []
    kind = a.get("kind") or "lab"
    if a.get("tutor") is False:
        label = {"quiz": "Quiz", "project": "Project"}.get(kind, "This assignment")
        parts.append(f"{label}: the tutor is off.")
    elif kind == "quiz":
        parts.append("Quiz.")
    if kind == "practice":
        parts.append("Practice: not graded.")
    if kind == "project":
        parts.append("Project: hand in the write-up and repository on the AI-TA web page.")
    due = a.get("my_due_at") or a.get("due_at")
    if due:
        ext = " (your extension)" if a.get("due_at") and due != a.get("due_at") else ""
        parts.append(f"Due {_local(due)}{ext}.")
        p = a.get("late_policy") or {}
        mode = p.get("mode") or "accept"
        if mode == "penalty":
            cut = f" Not accepted after {p['cutoff_days']:g} day(s)." if p.get("cutoff_days") else ""
            parts.append(f"Late work loses {p.get('penalty_percent_per_day', 0):g}% per started day.{cut}")
        else:
            parts.append(_LATE.get(mode, ""))
    return " ".join(x for x in parts if x)
