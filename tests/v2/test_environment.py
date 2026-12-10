"""The course's Python environment (phase 8e): the kernel released
notebooks ask for, and the setup cell that runs only in Colab."""

import pytest

from tests.v2.conftest import bearer
from tests.v2.test_threads import AID, CH, PROF, STUD, TA
from tests.v2.test_threads import setup as _setup  # noqa: F401  (autouse: course + published assignment)
from tests.v2.test_workspace import answer_cell, student_nb
from v2 import environment

ENV = {"kernel_name": "cp260", "display_name": "CP260 (2027)", "file": "name: cp260\ndependencies:\n  - numpy\n",
       "setup_url": "https://github.com/org/starter", "colab_packages": ["filterpy>=1.4.5", " open3d>=0.19,<0.21 ", ""]}


def patch(client, who=PROF, **body):
    return client.patch(f"/v2/courses/{CH}", headers=bearer(who), json=body)


def test_course_environment_in_released_notebooks(client):
    plain = student_nb(client)
    assert plain["cells"][0].get("id") != environment.SETUP_CELL_ID

    r = patch(client, environment=ENV)
    assert r.status_code == 200, r.text
    env = r.json()["environment"]
    assert env["colab_packages"] == ["filterpy>=1.4.5", "open3d>=0.19,<0.21"] and env["file_name"] == "environment.yml"
    # Students see it on the course page, to set up.
    assert client.get(f"/v2/courses/{CH}", headers=bearer(STUD)).json()["environment"]["kernel_name"] == "cp260"

    nb = student_nb(client)
    assert nb["metadata"]["kernelspec"] == {"name": "cp260", "display_name": "CP260 (2027)", "language": "python"}
    setup = nb["cells"][0]
    assert setup["id"] == environment.SETUP_CELL_ID and setup["cell_type"] == "code"
    assert setup["metadata"]["aita"] == {"item_id": "_preamble", "role": "instruction", "cell_id": "aita-setup"}
    assert setup["metadata"]["editable"] is False
    src = setup["source"]
    assert '"google.colab" in sys.modules' in src and "aita.panel()" in src
    # Each package is quoted, so ">" can't become a shell redirect in %pip.
    assert r'install -q \"aita-client\" \"filterpy>=1.4.5\" \"open3d>=0.19,<0.21\"' in src
    compile(src.replace("get_ipython()", "x").replace("display(", "print("), "setup", "exec")   # valid Python
    assert nb["cells"][1:] == plain["cells"]                    # the rest is untouched

    # A submission of that notebook ignores the setup cell.
    answer_cell(nb, "dof")["source"] = "Six."
    r = client.post(f"/v2/courses/{CH}/assignments/{AID}/submissions", headers=bearer(STUD), json={"notebook": nb})
    assert r.status_code == 201 and r.json()["answered"] == ["dof"]

    # Without Colab packages: the kernel only. Null removes the environment.
    assert patch(client, environment={"kernel_name": "cp260"}).status_code == 200
    nb = student_nb(client)
    assert nb["metadata"]["kernelspec"]["display_name"] == "cp260" and nb["cells"] == plain["cells"]
    assert patch(client, environment=None).json()["environment"] is None
    assert "kernelspec" not in student_nb(client)["metadata"]           # back to the uploaded notebook's own


def test_setup_cell_is_not_duplicated():
    nb = {"metadata": {}, "cells": [environment.setup_cell([]), {"cell_type": "markdown", "id": "a", "source": "x"}]}
    out = environment.apply(nb, {"kernel_name": "k", "colab_packages": ["numpy"]})
    assert [c["id"] for c in out["cells"]] == ["aita-setup", "a"] and '\\"numpy\\"' in out["cells"][0]["source"]
    assert environment.apply(nb, None) is nb


@pytest.mark.parametrize("env, msg", [
    ({"kernel_name": "CP260"}, "pattern"),
    ({"kernel_name": "cp 260"}, "pattern"),
    ({"kernel_name": "cp260", "colab_packages": ["numpy; rm -rf /"]}, "not a package name"),
    ({"kernel_name": "cp260", "colab_packages": ["x > y"]}, "not a package name"),
    ({"kernel_name": "cp260", "setup_url": "javascript:alert(1)"}, "must start with https"),
    ({"kernel_name": "cp260", "file_name": "setup.py"}, "environment.yml"),
])
def test_environment_validation(client, env, msg):
    r = patch(client, environment=env)
    assert r.status_code == 422 and msg in r.text


def test_only_instructors_set_it(client):
    assert patch(client, who=TA, environment={"kernel_name": "cp260"}).status_code == 403
    assert patch(client, who=STUD, environment={"kernel_name": "cp260"}).status_code == 403
