"""Client version, sent to the server with every request.

The ``X-AITA-Client`` header lists the client packages in use, like a user
agent: ``aita-client/0.1.0 jupyterlab-aita/0.1.0``. The server refuses a
package older than it supports with 426 and an upgrade hint (ARCHITECTURE
§8.6), so an old install fails with a clear message instead of a broken call.
Packages built on ``aita-client`` add themselves with :func:`register`.
"""

from __future__ import annotations

__version__ = "0.2.0"

HEADER = "X-AITA-Client"

_products: dict[str, str] = {"aita-client": __version__}


def register(name: str, version: str) -> None:
    """Add a package (for example ``jupyterlab-aita``) to the header."""
    _products[name] = version


def header_value() -> str:
    return " ".join(f"{n}/{v}" for n, v in _products.items())


def headers() -> dict[str, str]:
    return {HEADER: header_value()}
