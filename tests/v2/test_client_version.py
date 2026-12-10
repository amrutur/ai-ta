"""Notebook-client version check (phase 8f): an old client gets 426 with
the pip command; no header, newer and unknown packages pass."""

import pytest

import platform_config
from tests.v2.conftest import bearer
from tests.v2.test_threads import STUD
from v2 import client_version


@pytest.fixture
def mins():
    platform_config.use(platform_config.with_overrides(
        {"clients": {"min_versions": {"aita-client": "0.3.0", "jupyterlab-aita": "0.2.0"}}}))
    yield
    platform_config.use(None)


def me(client, header=None):
    h = bearer(STUD)
    if header is not None:
        h[client_version.HEADER] = header
    return client.get("/v2/me", headers=h)


def test_parse():
    assert client_version.parse("aita-client/0.1.0 jupyterlab-aita/1.2.10rc1 junk") == {
        "aita-client": (0, 1, 0), "jupyterlab-aita": (1, 2, 10)}
    assert client_version.parse(None) == {}


def test_old_client_is_told_how_to_upgrade(client, mins):
    assert me(client).status_code == 200                                    # no header: console, scripts
    assert me(client, "aita-client/0.3.0 jupyterlab-aita/0.2.0").status_code == 200
    assert me(client, "aita-client/1.0.0 other-tool/0.0.1").status_code == 200
    r = me(client, "aita-client/0.3.0 jupyterlab-aita/0.1.9")
    assert r.status_code == 426
    d = r.json()["detail"]
    assert d["error"] == "client_too_old" and (d["package"], d["have"], d["need"]) == ("jupyterlab-aita", "0.1.9", "0.2.0")
    assert "pip install -U jupyterlab-aita" in d["message"] and "restart JupyterLab" in d["message"]
    # Sign-in is checked too, before anything else: an old install fails at the first step.
    r = client.post("/v2/auth/device", json={"client": "x"}, headers={client_version.HEADER: "aita-client/0.2.9"})
    assert r.status_code == 426 and "%pip install -U aita-client" in r.json()["detail"]["message"]


def test_version_route(client, mins):
    assert client.get("/v2/version").json() == {
        "api": 2, "min_clients": {"aita-client": "0.3.0", "jupyterlab-aita": "0.2.0"}}


def test_shipped_minimums_accept_this_release():
    import tomllib
    from pathlib import Path

    root = Path(__file__).resolve().parents[2] / "packages"
    for pkg in ("aita-client", "jupyterlab-aita"):
        v = tomllib.loads((root / pkg / "pyproject.toml").read_text())["project"]["version"]
        assert client_version.too_old(f"{pkg}/{v}") is None, pkg


def test_bad_minimum_is_rejected():
    with pytest.raises(ValueError, match="not X.Y.Z"):
        platform_config.with_overrides({"clients": {"min_versions": {"aita-client": "1.0"}}})
