"""v1 compatibility (ARCHITECTURE §8.2): notebooks written for
``colab_grading_client`` keep running while instructors migrate.

v1 notebooks call ``authenticate(AI_TA_URL)``, then
``show_teaching_assist_button(session, AI_TA_URL, qnum, notebook_id,
institution_id, term_id, course_id)`` per question and
``show_submit_eval_button(...)`` once. Here they open the v2 panel instead,
on the matching question (``q{qnum}`` / ``Q{qnum}``) of the v1 course
handle built from institution, term and course, and the assignment
``notebook_id``. One panel serves all the question buttons of a notebook.
"""

from __future__ import annotations

import re

from aita.session import Session, Target
from aita.widget import GENERAL_ID, Panel


class _V1Session:
    """What ``authenticate`` returns; v1 code only passes it back in."""

    def __init__(self, server: str):
        self.server = server.rstrip("/")


def authenticate(AI_TA_URL: str) -> _V1Session:  # noqa: N803  (v1 signature)
    return _V1Session(AI_TA_URL)


def _course(institution_id: str, term_id: str, course_id: str) -> str:
    """The v1 course handle (``database.make_course_handle`` on the server)."""
    name = f"{institution_id}/{term_id}/{course_id}".lower()
    name = re.sub(r"[\s_]+", "-", name)
    name = re.sub(r"[^a-z0-9\-]", "", name)
    return re.sub(r"-+", "-", name).strip("-")


_panels: dict[tuple[str, str, str], Panel] = {}


def _panel(server: str, notebook_id: str, institution_id: str, term_id: str, course_id: str) -> Panel:
    key = (server.rstrip("/"), _course(institution_id, term_id, course_id), notebook_id)
    if key not in _panels:
        _panels[key] = Panel(Session(Target(*key)))
    return _panels[key]


def _question_id(panel: Panel, qnum: int) -> str:
    want = {f"q{qnum}", f"Q{qnum}", str(qnum)}
    for q in panel.questions:
        if q["id"] in want:
            return q["id"]
    return GENERAL_ID


_shown: set[int] = set()


def _show(p: Panel, qnum: int | None):
    """The panel the first time; afterwards a button that turns the panel to
    this question, so a notebook with ten question buttons has one panel."""
    from IPython.display import display

    if id(p) not in _shown:
        _shown.add(id(p))
        display(p)
        return p
    if qnum is None:
        return p
    import ipywidgets

    b = ipywidgets.Button(description=f"Ask the tutor about Q{qnum} (panel above)", button_style="info",
                          layout=ipywidgets.Layout(width="auto"))

    def go(_):
        if p.state == "ready":
            p.selected = _question_id(p, qnum)
            p._run(p._load_history)

    b.on_click(go)
    display(b)
    return b


def show_teaching_assist_button(session, AI_TA_URL: str, qnum: int, notebook_id: str, institution_id: str,  # noqa: N803
                                term_id: str, course_id: str, WAIT_TIME: float = 2.0):  # noqa: N803
    return _show(_panel(AI_TA_URL, notebook_id, institution_id, term_id, course_id), qnum)


def show_submit_eval_button(session, AI_TA_URL: str, notebook_id: str, institution_id: str, term_id: str,  # noqa: N803
                            course_id: str, WAIT_TIME: float = 2.0):  # noqa: N803
    return _show(_panel(AI_TA_URL, notebook_id, institution_id, term_id, course_id), None)
