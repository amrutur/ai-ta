"""JupyterLab side panel for AI-TA (ARCHITECTURE §8.1).

The front end (``jupyterlab-aita`` labextension) is the panel; this module
is the Jupyter server extension it calls (see :mod:`jupyterlab_aita.handlers`).
"""

from __future__ import annotations

__version__ = "0.2.1"


def _register_version() -> None:
    try:
        from aita import version
    except ImportError:  # aita-client missing: the routes will say so
        return
    version.register("jupyterlab-aita", __version__)


_register_version()


def _jupyter_labextension_paths():
    return [{"src": "labextension", "dest": "jupyterlab-aita"}]


def _jupyter_server_extension_points():
    return [{"module": "jupyterlab_aita"}]


def _load_jupyter_server_extension(server_app):
    from jupyterlab_aita.handlers import setup_handlers

    setup_handlers(server_app.web_app)
    server_app.log.info("jupyterlab_aita: AI-TA panel routes at %saita/", server_app.web_app.settings["base_url"])
