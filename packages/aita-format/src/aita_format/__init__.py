"""aita_format: one model for nbgrader, Otter-Grader and legacy AI-TA notebooks.

Typical use::

    from aita_format import read_assignment, extract_responses

    assignment = read_assignment(instructor_nb)          # format auto-detected
    answers = extract_responses(student_nb, assignment)  # {question_id: Response}

Notebooks are plain ``dict`` (parsed .ipynb JSON); Colab's
``{"ipynb": {...}}`` envelope is accepted too.
"""

from __future__ import annotations

__version__ = "0.1.0"

from . import align, items, legacy, media, nbgrader, otter
from .cells import trim_notebook
from .items import CellSeg, canonical_json, cell_sha, content_sha, is_stamped, release, segment, stamped_responses
from .legacy import FormatError
from .media import extract_media, inline_media, media_refs
from .model import BLOB_MIME, EPILOGUE, PREAMBLE, RESULT_MIME, Assignment, Image, Outputs, Question, Response, RubricComponent

__all__ = [
    "Assignment", "Image", "Outputs", "Question", "Response", "RubricComponent",
    "FormatError", "FORMATS", "detect_format", "read_assignment", "extract_responses",
    "trim_notebook", "items", "CellSeg", "segment", "release", "is_stamped", "stamped_responses",
    "PREAMBLE", "EPILOGUE", "RESULT_MIME", "content_sha", "cell_sha", "canonical_json",
    "BLOB_MIME", "media", "extract_media", "inline_media", "media_refs",
]

FORMATS = ("nbgrader", "otter", "legacy")
_READERS = {"nbgrader": nbgrader.read, "otter": otter.read, "legacy": legacy.read}


def detect_format(nb) -> str | None:
    """Return the assignment format of *nb*, or None if unrecognised.

    Order matters: nbgrader metadata is unambiguous; Otter delimiters are
    explicit; legacy markers (**Q1** / ##Ans) are plain text and checked last.
    """
    if nbgrader.looks_like(nb):
        return "nbgrader"
    if otter.looks_like(nb):
        return "otter"
    if legacy.looks_like(nb):
        return "legacy"
    return None


def read_assignment(nb, format: str | None = None) -> Assignment:
    """Parse an instructor (source) notebook into an Assignment."""
    fmt = format or detect_format(nb)
    if fmt is None:
        raise FormatError(
            "Could not recognise the assignment format. Use nbgrader cell metadata, "
            "Otter '# BEGIN QUESTION' cells, or AI-TA '**Q1**' / '##Ans' markers.")
    if fmt not in _READERS:
        raise FormatError(f"Unknown format {fmt!r}; expected one of {FORMATS}")
    assignment = _READERS[fmt](nb)
    if not assignment.questions:
        raise FormatError(f"No questions found in the notebook (format: {fmt}).")
    return assignment


def extract_responses(nb, assignment: Assignment) -> dict:
    """Return ``{question_id: Response}`` for a student notebook.

    A notebook released by the server (``release``) is read from its
    ``metadata.aita`` stamps only. Otherwise the format's own markers are
    used when the student notebook still has them (legacy markers, nbgrader
    metadata), with prompt alignment for any question not found that way
    (always the case for Otter).
    """
    if is_stamped(nb):
        return stamped_responses(nb, assignment)
    found: dict = {}
    fmt = detect_format(nb)
    if fmt == "nbgrader":
        found = nbgrader.responses(nb)
    elif fmt == "legacy":
        found = legacy.responses(nb)
    wanted = {q.id for q in assignment.questions}
    found = {k: v for k, v in found.items() if k in wanted}
    missing = wanted - set(found)
    if missing:
        for qid, resp in align.responses(nb, assignment).items():
            if qid in missing:
                found[qid] = resp
    return found
