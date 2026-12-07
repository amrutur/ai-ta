"""JupyterLab for the Galata tests (an empty server root, no token)."""

from jupyterlab.galata import configure_jupyter_server

configure_jupyter_server(c)  # noqa: F821  (c is the Jupyter config object)

# A developer's environment may hold source extensions that ask for a rebuild;
# that dialog would cover the page.
c.ServerApp.tornado_settings = {"page_config_data": {"buildCheck": False, "buildAvailable": False}}  # noqa: F821
