"""Normalized assignment model shared by every reader.

Readers work on the *instructor* (source) notebook and produce an
``Assignment``. For a *student* notebook, ``extract_responses`` returns the
student's ``Response`` per question id, using the instructor ``Assignment``
to locate questions when the student notebook no longer carries markers.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

# Item ids for instruction material outside any question (ARCHITECTURE §15.2).
PREAMBLE = "_preamble"
EPILOGUE = "_epilogue"

# Output type for instructor-defined structured results (device state,
# simulation metrics...). An instructor library displays a JSON object with
# this MIME type, e.g. IPython.display.display({RESULT_MIME: {...}}, raw=True);
# it reaches the platform as ``Outputs.results`` (ARCHITECTURE §15.2).
RESULT_MIME = "application/vnd.aita.result+json"

# A reference to media held in the platform's blob store, in place of inline
# bytes: ``{"sha256": hex, "mime": "image/png", "size": n}``. Used in cell
# outputs and markdown attachments of released notebooks (ARCHITECTURE §15.3).
BLOB_MIME = "application/vnd.aita.blob+json"


@dataclass
class Image:
    mime: str
    data: str  # base64, as stored in .ipynb


@dataclass
class Outputs:
    text: str = ""
    error: str = ""
    images: list[Image] = field(default_factory=list)
    results: dict[str, Any] = field(default_factory=dict)  # RESULT_MIME outputs, merged in order
    blobs: list[dict[str, Any]] = field(default_factory=list)  # BLOB_MIME references, in order

    def is_empty(self) -> bool:
        return not (self.text or self.error or self.images or self.results or self.blobs)

    def to_v1(self) -> dict[str, Any]:
        """Shape expected by the v1 server (``output`` field of /assist)."""
        out: dict[str, Any] = {}
        if self.text:
            out["text"] = self.text
        if self.error:
            out["error"] = self.error
        if self.images:
            out["inline_data"] = {"mime_type": self.images[-1].mime, "data": self.images[-1].data}
        return out


@dataclass
class RubricComponent:
    percent: float
    text: str


@dataclass
class Question:
    id: str
    points: float
    prompt: str
    context: str = ""
    kind: str = "written"  # "written" | "code"
    # Content of the answer region. In an instructor notebook this is the
    # model solution / rubric; in a student notebook, the student's answer.
    response: str = ""
    outputs: Outputs = field(default_factory=Outputs)
    rubric: list[RubricComponent] = field(default_factory=list)
    tests: list[str] = field(default_factory=list)
    chat: str = ""  # legacy "**Chat**" cell text for this question
    objectives: list[str] = field(default_factory=list)  # learning-objective ids (adaptivity hook)

    def rubric_text(self) -> str:
        """Rubric rendered the way the v1 scoring prompt expects it."""
        if not self.rubric:
            return self.response
        return " ".join(f"({c.percent:g}%): {c.text.strip()}" for c in self.rubric)


@dataclass
class Assignment:
    format: str  # "nbgrader" | "otter" | "legacy"
    questions: list[Question]
    title: str = ""
    preamble: str = ""

    @property
    def total_points(self) -> float:
        return sum(q.points for q in self.questions)

    def question(self, qid: str) -> Question | None:
        qid = str(qid)
        for q in self.questions:
            if q.id == qid:
                return q
        # Accept "Q3"/"q3" for legacy numeric ids and vice versa.
        alt = qid[1:] if qid[:1] in "qQ" and qid[1:].isdigit() else f"q{qid}"
        for q in self.questions:
            if q.id.lower() == alt.lower():
                return q
        return None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["total_points"] = self.total_points
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Assignment:
        qs = []
        for q in d.get("questions", []):
            o = q.get("outputs") or {}
            qs.append(Question(
                id=str(q["id"]),
                points=float(q.get("points", 0)),
                prompt=q.get("prompt", ""),
                context=q.get("context", ""),
                kind=q.get("kind", "written"),
                response=q.get("response", ""),
                outputs=Outputs(
                    text=o.get("text", ""), error=o.get("error", ""),
                    images=[Image(**i) for i in o.get("images", [])],
                ),
                rubric=[RubricComponent(**c) for c in q.get("rubric", [])],
                tests=list(q.get("tests", [])),
                chat=q.get("chat", ""),
                objectives=list(q.get("objectives", [])),
            ))
        return cls(format=d["format"], questions=qs, title=d.get("title", ""),
                   preamble=d.get("preamble", ""))


@dataclass
class Response:
    """A student's answer to one question."""
    question_id: str
    text: str = ""
    outputs: Outputs = field(default_factory=Outputs)
    chat: str = ""

    @property
    def is_blank(self) -> bool:
        return not self.text.strip() and self.outputs.is_empty()
