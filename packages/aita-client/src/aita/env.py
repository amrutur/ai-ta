"""Where the client runs, and how it reads the current notebook (ARCHITECTURE §8.2, §8.3).

* **Colab:** the live notebook from the front end (``get_ipynb``), unsaved
  edits included.
* **Jupyter** (Notebook 7, JupyterLab without the panel) and **VS Code:** the
  saved ``.ipynb`` file, found through ``JPY_SESSION_NAME`` / ``__session__``
  or ``__vsc_ipynb_file__``. Unsaved edits are not visible; :func:`stale_seconds`
  tells how far the file lags the last cell run, so the UI can ask for a save.
"""

from __future__ import annotations

import json
import os
import pathlib
import sys
import time

from aita.errors import AitaError

_last_run: float | None = None


def _ipython():
    try:
        from IPython import get_ipython
    except ImportError:
        return None
    return get_ipython()


def kind() -> str:
    """``colab``, ``vscode``, ``jupyter`` or ``api`` (no notebook)."""
    if "google.colab" in sys.modules:
        return "colab"
    ip = _ipython()
    if ip is None:
        return "api"  # a script, even one started from a VS Code terminal
    ns = getattr(ip, "user_ns", {}) or {}
    if "__vsc_ipynb_file__" in ns:
        return "vscode"
    if os.environ.get("JPY_SESSION_NAME") or "__session__" in ns or type(ip).__name__ == "ZMQInteractiveShell":
        return "jupyter"
    return "api"


def track_runs() -> None:
    """Record when cells run (IPython ``post_run_cell``), for :func:`stale_seconds`."""
    ip = _ipython()
    if ip is None or getattr(track_runs, "_on", False):
        return

    def _mark(*_):
        global _last_run
        _last_run = time.time()

    ip.events.register("post_run_cell", _mark)
    track_runs._on = True


def notebook_path() -> pathlib.Path | None:
    ip = _ipython()
    ns = getattr(ip, "user_ns", {}) or {}
    for p in (ns.get("__vsc_ipynb_file__"), ns.get("__session__"), os.environ.get("JPY_SESSION_NAME")):
        if p and str(p).endswith(".ipynb"):
            path = pathlib.Path(p)
            if not path.is_absolute():
                path = pathlib.Path.cwd() / path
            if path.exists():
                return path
    return None


def stale_seconds(path: pathlib.Path | None = None) -> float:
    """How long before the last cell run the notebook file was saved (0 = fresh)."""
    path = path or notebook_path()
    if path is None or _last_run is None:
        return 0.0
    lag = _last_run - path.stat().st_mtime
    return lag if lag > 2 else 0.0


def _colab_notebook(retries: int = 5, delay: float = 0.5) -> dict:
    from google.colab import _message  # type: ignore[import-not-found]

    last: Exception | None = None
    for attempt in range(retries):
        try:
            nb = _message.blocking_request("get_ipynb", timeout_sec=10)
            if nb:
                return nb.get("ipynb", nb) if isinstance(nb, dict) else nb
        except Exception as e:  # noqa: BLE001  (timeouts, oversized outputs)
            last = e
        time.sleep(delay * (2 ** attempt))
    raise AitaError(0, "Could not read the notebook from Colab. If cells have very large outputs "
                       f"(3D views, big plots), clear them and try again. ({type(last).__name__ if last else 'empty'})")


def read_notebook() -> dict:
    """The current notebook as nbformat JSON."""
    k = kind()
    if k == "colab":
        return _colab_notebook()
    path = notebook_path()
    if path is None:
        raise AitaError(0, "Could not find this notebook's file. Pass the notebook explicitly, "
                           "or open it in Jupyter, JupyterLab, VS Code or Colab.")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise AitaError(0, f"Could not read {path.name}: {e}") from None
