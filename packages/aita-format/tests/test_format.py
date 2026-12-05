import json
import pathlib

import aita_format as F
import pytest
from nbutil import code, image, md, nb, raw, stream

REPO = pathlib.Path(__file__).resolve().parents[3]
EXAMPLES = REPO / "examples"


# ---------------------------------------------------------------------------
# detect_format
# ---------------------------------------------------------------------------

def test_detect_each_format():
    assert F.detect_format(nb(md("**Q1** (2)\nWhat?"), md("##Ans\n4"))) == "legacy"
    assert F.detect_format(nb(md("x", grade_id="q1", solution=True, grade=True, points=1))) == "nbgrader"
    assert F.detect_format(nb(raw("# BEGIN QUESTION\nname: q1"), raw("# END QUESTION"))) == "otter"
    assert F.detect_format(nb(md("hello"))) is None


def test_unrecognised_raises():
    with pytest.raises(F.FormatError):
        F.read_assignment(nb(md("just text")))


def test_colab_envelope_accepted():
    inner = nb(md("**Q1** (2)\nWhat?"), md("##Ans\n4"))
    assert F.read_assignment({"ipynb": inner}).questions[0].id == "1"


# ---------------------------------------------------------------------------
# legacy
# ---------------------------------------------------------------------------

def test_legacy_quiz_example():
    a = F.read_assignment(json.loads((EXAMPLES / "Quiz_Example.ipynb").read_text()))
    assert a.format == "legacy"
    assert [q.id for q in a.questions] == ["1", "2"]
    assert [q.points for q in a.questions] == [2.0, 4.0]
    for q in a.questions:
        assert abs(sum(c.percent for c in q.rubric) - 100) < 1e-6
        assert len(q.rubric) > 1
        assert q.chat  # instructor's chat message to the tutor
    assert "degrees of freedom" in a.questions[0].prompt


def test_legacy_coding_example():
    a = F.read_assignment(json.loads((EXAMPLES / "Coding_Heavy_Lab.ipynb").read_text()))
    assert [q.id for q in a.questions] == ["1", "2", "3", "4", "5", "6"]
    assert [q.kind for q in a.questions] == ["code"] * 5 + ["written"]
    assert "KD tree" in a.questions[0].prompt
    assert "KDTreeFlann" in a.questions[0].response


def test_legacy_marks_default_and_decimal():
    a = F.read_assignment(nb(md("**Q1**\nA?"), md("##Ans\nx"), md("**Q2 : 2.5**\nB?"), md("##Ans\ny")))
    assert [q.points for q in a.questions] == [10.0, 2.5]


def test_legacy_bad_percentages():
    with pytest.raises(F.FormatError):
        F.read_assignment(nb(md("**Q1** (2)\nA?"), md("##Ans\n##30% a ##30% b")))


def test_legacy_duplicate_question():
    with pytest.raises(F.FormatError):
        F.read_assignment(nb(md("**Q1**\nA?"), md("##Ans"), md("**Q1**\nB?"), md("##Ans")))


def test_legacy_student_responses_and_outputs():
    student = nb(
        md("Intro"),
        md("**Q1** (2)\nCompute 2+2"),
        code("## Ans\nprint(2+2)", outputs=[stream("4\n")]),
        code("plt.plot()", outputs=[image()]),
        md("**Chat with TA**\nIs this right?"),
        code("ta.show_teaching_assist_button(session, URL, 1, nb_id, i, t, c)"),
    )
    a = F.read_assignment(student)
    r = F.extract_responses(student, a)["1"]
    assert "print(2+2)" in r.text
    assert r.outputs.text == "4\n"
    assert len(r.outputs.images) == 1
    assert r.chat == "Is this right?"
    assert r.outputs.to_v1()["inline_data"]["mime_type"] == "image/png"


def _load_v1_client_parser():
    """Import colab_grading_client.parse_notebook with Colab-only imports stubbed."""
    import sys
    import types
    src = REPO.parent / "colab_grading_client" / "src" / "colab_grading_client.py"
    if not src.exists():
        pytest.skip("colab_grading_client repo not checked out next to ai-ta")
    for name in ["google.colab", "google.colab._message", "google.colab.auth",
                 "googleapiclient", "googleapiclient.discovery", "googleapiclient.http"]:
        sys.modules.setdefault(name, types.ModuleType(name))
    sys.modules["google.colab"]._message = sys.modules["google.colab._message"]
    sys.modules["google.colab"].auth = sys.modules["google.colab.auth"]
    sys.modules["googleapiclient.discovery"].build = None
    sys.modules["googleapiclient.http"].MediaIoBaseDownload = None
    ns: dict = {"__name__": "v1client"}
    exec(compile(src.read_text(), str(src), "exec"), ns)
    return ns["parse_notebook"]


@pytest.mark.parametrize("name", ["Quiz_Example.ipynb", "Coding_Heavy_Lab.ipynb", "Math_Heavy_Lab.ipynb"])
def test_legacy_matches_v1_client(name):
    """The port must agree with the v1 client parser on real course notebooks."""
    pytest.importorskip("ipywidgets")
    parse_v1 = _load_v1_client_parser()
    raw_nb = json.loads((EXAMPLES / name).read_text())
    v1 = parse_v1({"ipynb": raw_nb})
    assert v1 is not None
    contexts, questions, answers, _outputs, chats, max_marks = v1
    a = F.read_assignment(raw_nb, format="legacy")
    assert [q.id for q in a.questions] == list(questions)
    assert a.total_points == pytest.approx(max_marks)
    for q in a.questions:
        assert q.prompt == questions[q.id]["question"]
        assert q.points == questions[q.id]["marks"]
        assert [(c.percent, c.text) for c in q.rubric] == [(c["percent"], c["component"]) for c in answers[q.id]]
        # v1 keeps the "**Chat ...**" header line in the chat text; the port strips it.
        assert q.chat in chats.get(q.id, "")


# ---------------------------------------------------------------------------
# nbgrader
# ---------------------------------------------------------------------------

def _nbgrader_source():
    return nb(
        md("# Lab 1\nWelcome."),
        md("Some background on squares.", locked=True, grade_id="intro", solution=False, grade=False),
        md("**Part A.** Write `square(x)`."),
        code("def square(x):\n    ### BEGIN SOLUTION\n    return x * x\n    ### END SOLUTION",
             grade_id="square", solution=True, grade=False),
        code("assert square(3) == 9", grade_id="square_test", solution=False, grade=True, points=2, locked=True),
        code("assert square(-2) == 4", grade_id="square_test2", solution=False, grade=True, points=1, locked=True),
        md("**Part B.** Explain why squares are non-negative."),
        md("Because x*x >= 0 for real x.", grade_id="explain", solution=True, grade=True, points=3),
        md("**Part C.** Plot something.", task=True, grade_id="plot_task", points=4),
        code("plt.plot([1, 2])", outputs=[image()]),
        md("# Appendix"),
    )


def test_nbgrader_read():
    a = F.read_assignment(_nbgrader_source())
    assert a.format == "nbgrader"
    ids = [q.id for q in a.questions]
    assert ids == ["square", "explain", "plot_task"]
    sq, ex, task = a.questions
    assert sq.points == 3 and sq.kind == "code" and len(sq.tests) == 2
    assert "Write `square(x)`" in sq.prompt
    assert "return x * x" in sq.response and "BEGIN SOLUTION" not in sq.response
    assert ex.points == 3 and ex.kind == "written" and "x*x >= 0" in ex.response
    assert task.points == 4 and "Plot something" in task.prompt
    assert "plt.plot" in task.response and len(task.outputs.images) == 1
    assert "Appendix" not in task.response
    assert a.total_points == 10
    assert "Welcome" in a.preamble


def test_nbgrader_student_placeholders_and_answers():
    student = _nbgrader_source()
    student["cells"][3]["source"] = "def square(x):\n    # YOUR CODE HERE\n    raise NotImplementedError()"
    student["cells"][7]["source"] = "YOUR ANSWER HERE"
    a = F.read_assignment(_nbgrader_source())
    blank = F.extract_responses(student, a)
    assert blank["explain"].is_blank
    assert blank["square"].text.strip() == "def square(x):"

    student["cells"][7]["source"] = "Squares of reals are >= 0."
    assert F.extract_responses(student, a)["explain"].text == "Squares of reals are >= 0."


# ---------------------------------------------------------------------------
# otter
# ---------------------------------------------------------------------------

def _otter_source():
    return nb(
        raw("# ASSIGNMENT CONFIG\nexport_cell: false"),
        md("# HW 1"),
        md("Recall that the mean is the sum divided by the count."),
        raw("# BEGIN QUESTION\nname: q1\npoints: 2"),
        md("**Question 1.** Compute the mean of `xs` and store it in `m`."),
        code("m = sum(xs) / len(xs) # SOLUTION", outputs=[stream("2.0\n")]),
        raw("# BEGIN TESTS"),
        code("assert m == 2.0"),
        raw("# END TESTS"),
        raw("# END QUESTION"),
        md("```otter\n# BEGIN QUESTION\nname: q2\nmanual: true\npoints: [1, 2]\n```"),
        md("**Question 2.** Why use the median for skewed data?"),
        raw("# BEGIN SOLUTION"),
        md("The median is robust to outliers."),
        raw("# END SOLUTION"),
        raw("# BEGIN PROMPT"),
        md("_Type your answer here._"),
        raw("# END PROMPT"),
        raw("# END QUESTION"),
    )


def test_otter_read():
    a = F.read_assignment(_otter_source())
    assert a.format == "otter"
    q1, q2 = a.questions
    assert (q1.id, q1.points, q1.kind) == ("q1", 2.0, "code")
    assert q1.response == "m = sum(xs) / len(xs)"
    assert q1.tests == ["assert m == 2.0"]
    assert "Compute the mean" in q1.prompt
    assert "mean is the sum" in q1.context or "mean is the sum" in a.preamble
    assert (q2.id, q2.points, q2.kind) == ("q2", 3.0, "written")
    assert q2.response == "The median is robust to outliers."
    assert "Type your answer" not in q2.response


def test_otter_student_notebook_alignment():
    """Released Otter notebooks have no delimiters: align on prompts and grader.check."""
    a = F.read_assignment(_otter_source())
    student = nb(
        md("# HW 1"),
        md("Recall that the mean is the sum divided by the count."),
        md("**Question 1.** Compute the mean of `xs` and store it in `m`."),
        code("m = sum(xs)/len(xs)", outputs=[stream("2.0\n")]),
        code('grader.check("q1")'),
        md("<!-- BEGIN QUESTION -->\n\n**Question 2.** Why use the median for skewed data?"),
        md("Because outliers pull the mean."),
        md("<!-- END QUESTION -->"),
    )
    r = F.extract_responses(student, a)
    assert r["q1"].text == "m = sum(xs)/len(xs)"
    assert r["q1"].outputs.text == "2.0\n"
    assert r["q2"].text == "Because outliers pull the mean."


def test_alignment_stops_at_next_context():
    a = F.Assignment(format="otter", questions=[
        F.Question(id="1", points=1, prompt="First?"),
        F.Question(id="2", points=1, prompt="Second?", context="Background for the second question."),
    ])
    student = nb(md("First?"), md("my answer"), md("Background for the second question."),
                 md("Second?"), md("other"))
    r = F.align.responses(student, a)
    assert r["1"].text == "my answer"
    assert r["2"].text == "other"


# ---------------------------------------------------------------------------
# model & trimming
# ---------------------------------------------------------------------------

def test_roundtrip_dict():
    a = F.read_assignment(_nbgrader_source())
    b = F.Assignment.from_dict(json.loads(json.dumps(a.to_dict())))
    assert b == a
    assert b.question("plot_task").points == 4


def test_question_lookup_aliases():
    a = F.read_assignment(nb(md("**Q3** (1)\nX?"), md("##Ans\nx")))
    assert a.question("Q3") is a.question("3") is not None


def test_trim_notebook():
    big = "x" * 50_000
    n = nb(code("print()", outputs=[
        stream(big),
        {"output_type": "display_data", "data": {"text/html": "<div/>"}, "metadata": {}},
        image(data="A" * 1_000_000),
        image(),
    ]))
    t = F.trim_notebook(n, max_text_chars=1000)
    outs = t["cells"][0]["outputs"]
    assert len(outs[0]["text"]) < 1100
    assert len(outs) == 3  # html-only output dropped
    assert "image/png" not in outs[1]["data"]  # oversized image dropped, text/plain fallback kept
    assert "image/png" in outs[2]["data"]
    assert n["cells"][0]["outputs"][0]["text"] == big  # input untouched


def test_objectives_from_metadata_and_otter_config():
    leg = md("**Q1** (1)\nWhat?")
    leg["metadata"]["aita"] = {"objectives": ["kinematics.dof"]}
    assert F.read_assignment(nb(leg, md("##Ans\nx"))).questions[0].objectives == ["kinematics.dof"]

    ans = md("x", grade_id="q1", solution=True, grade=True, points=1)
    ans["metadata"]["aita"] = {"objectives": ["a", "b"]}
    assert F.read_assignment(nb(md("Prompt"), ans)).questions[0].objectives == ["a", "b"]

    o = F.read_assignment(nb(raw("# BEGIN QUESTION\nname: q1\nobjectives: [stats.mean]"),
                             md("Q?"), code("m = 1 # SOLUTION"), raw("# END QUESTION")))
    assert o.questions[0].objectives == ["stats.mean"]
