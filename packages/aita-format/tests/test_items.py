"""Items, roles, stamped release and stamp-based answer extraction (ARCHITECTURE §15.2)."""

import json

import aita_format as F
import pytest
from nbutil import code, md, nb
from test_format import EXAMPLES, _nbgrader_source, _otter_source


def roles(segs):
    return [(s.item_id, s.role) for s in segs]


def test_nbgrader_segments():
    src = _nbgrader_source()
    segs = F.segment(src, F.read_assignment(src))
    assert len(segs) == len(src["cells"])
    r = roles(segs)
    assert r[0] == (F.PREAMBLE, "instruction")
    assert ("square", "prompt") in r and ("square", "answer") in r and ("square", "test") in r
    assert ("explain", "answer") in r and ("plot_task", "prompt") in r and ("plot_task", "answer") in r
    assert r[-1] == (F.EPILOGUE, "instruction")  # "# Appendix"


def test_otter_segments():
    src = _otter_source()
    r = roles(F.segment(src, F.read_assignment(src)))
    assert r[0] == (F.PREAMBLE, "marker") and r[1] == (F.PREAMBLE, "instruction")
    assert r[4] == ("q1", "prompt") and r[5] == ("q1", "answer") and r[7] == ("q1", "test")
    assert ("q2", "placeholder") in r and r[13] == ("q2", "answer")
    assert all(role == "marker" for (item, role), c in zip(r, src["cells"], strict=True) if c["cell_type"] == "raw")


def test_legacy_segments_quiz_example():
    src = json.loads((EXAMPLES / "Quiz_Example.ipynb").read_text())
    a = F.read_assignment(src)
    r = roles(F.segment(src, a))
    for q in a.questions:
        assert (q.id, "prompt") in r and (q.id, "answer") in r
    assert any(role == "marker" for _, role in r)  # v1 button cells


@pytest.mark.parametrize("source", [_nbgrader_source, _otter_source,
                                    lambda: json.loads((EXAMPLES / "Quiz_Example.ipynb").read_text()),
                                    lambda: json.loads((EXAMPLES / "Coding_Heavy_Lab.ipynb").read_text()),
                                    lambda: json.loads((EXAMPLES / "Math_Heavy_Lab.ipynb").read_text())])
def test_release_hides_solutions_and_stamps_every_cell(source):
    src = source()
    a = F.read_assignment(src)
    student, segs = F.release(src, a)
    text = json.dumps(student)
    for q in a.questions:
        sol = q.response.strip()
        if len(sol) > 25:
            assert sol not in text, f"solution of {q.id} leaked"
        for t in q.tests if a.format == "otter" else []:
            assert t not in text
    for c in student["cells"]:
        st = c["metadata"]["aita"]
        assert st["role"] in F.items.ROLES and c["id"] == st["cell_id"]
        assert (c["metadata"].get("editable") is False) == (st["role"] != "answer")
    assert len({c["id"] for c in student["cells"]}) == len(student["cells"])
    # Every question has exactly one answer cell, and a fresh release reads as blank.
    answer_items = [s.item_id for s in segs if s.role == "answer"]
    assert sorted(answer_items) == sorted(q.id for q in a.questions)
    assert all(r.is_blank for r in F.extract_responses(student, a).values())
    # Release is deterministic.
    assert F.release(src, a)[0] == student


def test_stamped_answers_survive_edits_and_scratch_cells():
    src = _nbgrader_source()
    a = F.read_assignment(src)
    student, _ = F.release(src, a)
    cells = student["cells"]
    ans = {c["metadata"]["aita"]["item_id"]: i for i, c in enumerate(cells) if c["metadata"]["aita"]["role"] == "answer"}
    cells[ans["explain"]]["source"] = "Because x*x >= 0."
    cells.insert(ans["explain"] + 1, md("Also |x|^2 = x^2."))          # scratch cell, no stamp
    for c in cells:                                                    # student edits every prompt
        if c["metadata"].get("aita", {}).get("role") == "prompt":
            c["source"] = "(edited) " + c["source"]
    cells.reverse()                                                    # ...and wild reordering upstream
    cells.reverse()
    r = F.extract_responses(student, a)
    assert r["explain"].text == "Because x*x >= 0.\nAlso |x|^2 = x^2."
    assert r["square"].is_blank


def test_explicit_item_ids_from_metadata():
    src = _nbgrader_source()
    src["cells"].insert(1, md("A short refresher on functions.") | {"metadata": {"aita": {"item_id": "refresher", "role": "instruction"}}})
    segs = F.segment(src, F.read_assignment(src))
    assert (segs[1].item_id, segs[1].role) == ("refresher", "instruction")
    assert [i["item_id"] for i in F.items.items(segs)][:2] == [F.PREAMBLE, "refresher"]


def test_cell_ids_kept_when_present():
    src = nb(md("Intro"), md("Q?"), md("A.", grade_id="q", solution=True, grade=True, points=1))
    src["cells"][1]["id"] = "keep-me"
    segs = F.segment(src, F.read_assignment(src))
    assert segs[1].cell_id == "keep-me" and segs[0].cell_id == "aita-0000"


def test_code_answer_outputs_from_stamps():
    src = _nbgrader_source()
    a = F.read_assignment(src)
    student, _ = F.release(src, a)
    i = next(i for i, c in enumerate(student["cells"])
             if c["metadata"]["aita"] == {**c["metadata"]["aita"], "item_id": "square", "role": "answer"})
    student["cells"][i] = {**student["cells"][i], "source": "def square(x):\n    return x*x",
                           "outputs": [{"output_type": "stream", "name": "stdout", "text": "ok\n"}]}
    r = F.extract_responses(student, a)["square"]
    assert "return x*x" in r.text and r.outputs.text == "ok\n"


def test_question_without_answer_region_gets_one():
    src = nb(md("**Q1** (2)\nExplain."), md("##Ans\nBecause."), md("**Q2** (3)\nDerive H."), code("x = 1"))
    a = F.read_assignment(src)
    student, segs = F.release(src, a)
    assert [(s.item_id, s.role) for s in segs if s.role == "answer"] == [("1", "answer"), ("2", "answer")]
    student["cells"][-1]["source"] = "H = [[1, 0]]"
    assert F.extract_responses(student, a)["2"].text == "H = [[1, 0]]"


# ---------------------------------------------------------------------------
# Structured results (device / simulation state) and the shared content hash
# ---------------------------------------------------------------------------

def _result_out(value, text="Pose(...)"):
    return {"output_type": "display_data", "metadata": {},
            "data": {F.RESULT_MIME: value, "text/plain": text}}


def test_result_outputs_are_parsed_and_merged():
    c = code("robot.run()", outputs=[
        {"output_type": "stream", "name": "stdout", "text": "moving\n"},
        _result_out({"pose": [[0, 1], [2, 3]], "ok": True}),
        _result_out(json.dumps({"ok": False, "err_m": 0.02})),   # JSON string form
        _result_out([1, 2]),                                     # not an object: ignored
    ])
    o = F.cells.outputs(c)
    assert o.text == "moving\n"  # the result's text/plain repr is not duplicated
    assert o.results == {"pose": [[0, 1], [2, 3]], "ok": False, "err_m": 0.02}
    merged = F.cells.merge_outputs([o, F.cells.outputs(code("x", outputs=[_result_out({"t": 3})]))])
    assert merged.results["t"] == 3 and not merged.is_empty()


def test_trim_keeps_small_results_and_drops_huge_ones():
    small, big = _result_out({"a": 1}), _result_out({"blob": "x" * 50})
    out = F.trim_notebook(nb(code("a", outputs=[small]), code("b", outputs=[big])), max_text_chars=30)
    assert F.RESULT_MIME in out["cells"][0]["outputs"][0]["data"]
    assert F.RESULT_MIME not in out["cells"][1]["outputs"][0]["data"]


def test_content_sha():
    assert F.content_sha("s", "o", "e") == F.items.sha256("s\0o\0e")  # unchanged without results
    with_r = F.content_sha("s", "o", "e", {"b": 1, "a": [1.5]})
    assert with_r == F.items.sha256('s\0o\0e\0{"a":[1.5],"b":1}') == F.content_sha("s", "o", "e", {"a": [1.5], "b": 1})
    c = code("x = 1", outputs=[{"output_type": "stream", "name": "stdout", "text": "1\n"}, _result_out({"v": 1})])
    assert F.cell_sha(c) == F.content_sha("x = 1", "1\n", "", {"v": 1})


def test_release_cell_hashes_are_content_hashes():
    src = _nbgrader_source()
    out, segs = F.release(src, F.read_assignment(src))
    for s, cell in zip(segs, out["cells"], strict=True):
        assert s.sha256 == F.cell_sha(cell)


def test_stamped_responses_carry_results():
    src = _nbgrader_source()
    a = F.read_assignment(src)
    out, segs = F.release(src, a)
    k = next(s.index for s in segs if s.item_id == "square" and s.role == "answer")
    out["cells"][k]["source"] = "def square(x): return x * x\nsquare(3)"
    out["cells"][k]["outputs"] = [_result_out({"value": 9})]
    assert F.extract_responses(out, a)["square"].outputs.results == {"value": 9}
