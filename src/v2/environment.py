"""The course's Python environment in released notebooks (phase 8e, ROLES §6).

A course may carry ``environment = {kernel_name, display_name, file_name,
file, setup_url, colab_packages}``. Every notebook a student downloads then
names the course kernel in ``metadata.kernelspec``, so JupyterLab starts
the course environment (built from the file on a laptop, or provided by the
course's JupyterHub). When ``colab_packages`` is set (even empty), the
notebook also starts with a setup cell that, in Colab only, installs
``aita-client`` and those packages and shows the tutor panel. It does
nothing anywhere else.

Applied at download, so changing the course environment needs no re-upload.
"""

from __future__ import annotations

import copy
import json

SETUP_CELL_ID = "aita-setup"


def kernelspec(env: dict) -> dict:
    name = env["kernel_name"]
    return {"name": name, "display_name": env.get("display_name") or name, "language": "python"}


def setup_source(packages: list[str]) -> str:
    args = " ".join(json.dumps(p) for p in ["aita-client", *packages])
    return (
        "# Setup for Google Colab: installs the AI-TA tutor panel and this course's packages,\n"
        "# then shows the panel. Run it first. Outside Colab (your laptop, the course's\n"
        "# JupyterHub) it does nothing: the course environment already has everything.\n"
        "import sys\n"
        "\n"
        'if "google.colab" in sys.modules:\n'
        f"    get_ipython().run_line_magic(\"pip\", {json.dumps('install -q ' + args)})\n"
        "    import aita\n"
        "\n"
        "    display(aita.panel())\n"
    )


def setup_cell(packages: list[str]) -> dict:
    return {
        "cell_type": "code", "id": SETUP_CELL_ID, "execution_count": None, "outputs": [],
        "source": setup_source(packages),
        "metadata": {"editable": False, "deletable": False,
                     "aita": {"item_id": "_preamble", "role": "instruction", "cell_id": SETUP_CELL_ID}},
    }


def apply(nb: dict, env: dict | None) -> dict:
    """*nb* with the course kernel and, when configured, the Colab setup cell."""
    if not env or not env.get("kernel_name"):
        return nb
    nb = {**nb, "metadata": {**(nb.get("metadata") or {}), "kernelspec": kernelspec(env)}}
    nb["metadata"].setdefault("language_info", {"name": "python"})
    if env.get("colab_packages") is not None:
        cells = [c for c in nb.get("cells") or [] if c.get("id") != SETUP_CELL_ID]
        nb["cells"] = [setup_cell(list(env["colab_packages"])), *copy.deepcopy(cells)]
    return nb
