"""Adaptivity policy interface (ARCHITECTURE §14).

``next_activity`` is the single place where a future policy (rule-based, a
student model, or an LLM) decides what a student should see next: a
practice item from ``courses/{ch}/item_bank``, a hint, or nothing.

v2.0 deliberately returns ``None``: the hooks (interaction log, hidden
assessment, objectives) collect the signal now so that a policy can be
plugged in later without changing clients or storage.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from v2.store import Store


@dataclass
class Activity:
    kind: str                      # "practice_item" | "hint" | "review"
    title: str
    body: str = ""                 # Markdown shown to the student
    item_id: str | None = None     # courses/{ch}/item_bank/{id} when kind == practice_item
    question_id: str | None = None
    cells: list[dict] = field(default_factory=list)  # notebook cells a client may insert


async def next_activity(store: Store, course_handle: str, assignment_id: str,
                        student: str) -> Activity | None:
    return None
