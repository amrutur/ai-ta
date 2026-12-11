"""scripts/v2_dry_run.py, run in process against the app with a fake model,
so the staging dry run's API pass stays in step with the routes."""

import importlib.util
import sys
from pathlib import Path

import pytest

from tests.v2.conftest import ADMIN
from v2 import authz, routes_threads

spec = importlib.util.spec_from_file_location("dry_run", Path(__file__).parents[2] / "scripts" / "v2_dry_run.py")
dry_run = importlib.util.module_from_spec(spec)
sys.modules["dry_run"] = dry_run  # dataclasses look the module up
spec.loader.exec_module(dry_run)


def tokens(**who):
    return {role: authz.issue_access_token(email, role.title())[0] for role, email in who.items()}


@pytest.fixture(autouse=True)
def _fresh():
    routes_threads._busy.clear()


@pytest.mark.parametrize("with_ta", [False, True])
def test_the_whole_workflow_passes(client, llm, with_ta):
    who = {"admin": ADMIN, "instructor": "prof@test.com", "student": "stud@test.com"}
    if with_ta:
        who["ta"] = "ta@test.com"
    run = dry_run.Run("http://testserver", tokens(**who), http=client)
    info = run.run()
    assert all(ok for _, ok, _ in run.out), run.out
    assert info["course_handle"] and len(run.out) == 18 + with_ta
    assert any("decided by " + ("ta" if with_ta else "instructor") in note for _, _, note in run.out)


def test_admin_as_instructor_and_a_failing_step(client, llm):
    run = dry_run.Run("http://testserver", tokens(admin=ADMIN, instructor=ADMIN, student="stud@test.com"), http=client)
    llm.grade_error_for = "rigid body"
    with pytest.raises(dry_run.Failed):
        run.run()
    name, ok, note = run.out[-1]
    assert name.startswith("staff: grade") and not ok and "errors on" in note
    assert "instructor added" not in " ".join(n for n, _, _ in run.out)


def test_the_student_must_be_someone_else(client, llm):
    run = dry_run.Run("http://testserver", tokens(admin=ADMIN, instructor=ADMIN, student=ADMIN), http=client)
    with pytest.raises(dry_run.Failed):
        run.run()
    assert "different account" in run.out[-1][2]
