"""Pure helpers: history assembly, assessment parsing, grading prompt and marks."""

import pytest
from aita_format import Question, RubricComponent

import platform_config
from v2 import grading, tutor


def turns(*pairs):
    return [{"role": r, "text": t} for r, t in pairs]


def test_history_alternates_and_starts_with_user():
    msgs = tutor.history_messages(turns(("tutor", "orphan"), ("student", "a"), ("student", "b"), ("tutor", "c")))
    assert [m.role for m in msgs] == ["user", "model"]
    assert msgs[0].plain_text() == "a\n\nb"


def test_history_budget_keeps_newest(monkeypatch):
    platform_config.use(platform_config.with_overrides({"tutor": {"history_chars": 10}}))
    msgs = tutor.history_messages(turns(("student", "x" * 8), ("tutor", "y" * 8), ("student", "new"), ("tutor", "ok")))
    assert [m.plain_text() for m in msgs] == ["new", "ok"]


@pytest.mark.parametrize("raw,expected", [
    ('{"correctness": 1.7, "objectives": ["a", "z"], "misconceptions": [], "hint_level": 9, "off_topic": 0}',
     {"correctness": 1.0, "objectives": ["a"], "misconceptions": [], "hint_level": 3, "off_topic": False}),
    ('```json\n{"correctness": -1, "hint_level": -2}\n```',
     {"correctness": 0.0, "objectives": [], "misconceptions": [], "hint_level": 0, "off_topic": False}),
])
def test_parse_assessment_clamps(raw, expected):
    assert tutor.parse_assessment(raw, ["a"]) == expected


@pytest.mark.parametrize("raw", ["nope", "[1, 2]", '{"correctness": "high"}'])
def test_parse_assessment_rejects(raw):
    with pytest.raises(ValueError):
        tutor.parse_assessment(raw, [])


def test_rubric_for_scoring_uses_absolute_marks():
    q = Question(id="1", points=4, prompt="p", rubric=[RubricComponent(50, "a"), RubricComponent(50, "b")])
    assert grading.rubric_for_scoring(q) == "(2) a (2) b"
    q2 = Question(id="2", points=3, prompt="p", response="model answer", tests=["assert f(1) == 2"])
    assert grading.rubric_for_scoring(q2).startswith("(3) model answer {Autograder tests")


def test_parse_marks():
    assert grading.parse_marks("... The total marks is 3.5.", 5) == 3.5
    assert grading.parse_marks("total marks: 12", 5) == 5
    with pytest.raises(ValueError):
        grading.parse_marks("no score here", 5)
