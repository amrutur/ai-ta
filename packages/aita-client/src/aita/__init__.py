"""AI-TA notebook client.

In a notebook downloaded from AI-TA (Colab, Jupyter, VS Code)::

    import aita
    aita.panel()

The panel signs you in on first use (a link to approve, or the connect key
your LMS showed), lets you ask the tutor about each question, and submits.
Outside a notebook, :func:`login` and :class:`aita.api.Client` give scripts
the same API.
"""

from __future__ import annotations

from aita import auth, env
from aita.api import Client
from aita.errors import AitaError
from aita.session import Session, Target, target_from
from aita.version import __version__

__all__ = ["AitaError", "Client", "Session", "login", "panel", "__version__"]


def _target(server, course, assignment) -> Target:
    nb = None
    if not (server and course and assignment):
        try:
            nb = env.read_notebook()
        except AitaError:
            nb = None
    return target_from(nb, server, course, assignment)


def panel(server: str | None = None, course: str | None = None, assignment: str | None = None):
    """Show the tutor panel for this notebook. Server, course and assignment
    come from the notebook's ``metadata.aita`` unless given."""
    from aita.widget import Panel

    env.track_runs()
    return Panel(Session(_target(server, course, assignment)))


def login(server: str, connect_key: str | None = None, *, wait: bool = True) -> Client:
    """Sign in to *server* and return an API client. Uses a cached token when
    one is valid; else redeems *connect_key*, else runs the device flow
    (prints the link and waits for approval)."""
    tok = auth.load_token(server)
    if tok is None and connect_key:
        tok = auth.redeem_connect_key(server, connect_key)
    if tok is None:
        flow = auth.start_device_flow(server, client=f"aita-client ({env.kind()})")
        print(f"Open {flow.verification_uri_complete}\nand approve the code {flow.user_code}.")
        if not wait:
            raise AitaError(401, "Sign-in started; call login() again after approving.")
        tok = flow.poll()
        print(f"Signed in as {tok.email or 'you'}.")
    return Client(server, tok.access_token)
