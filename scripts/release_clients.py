"""Keep the notebook-client packages on one version (phase 8f).

aita-format, aita-client and jupyterlab-aita are released together, from a
``clients-vX.Y.Z`` tag (.github/workflows/release-clients.yml), all with
version X.Y.Z, and each pins the one it builds on with ``==``. This script
sets that version everywhere and checks it:

    python scripts/release_clients.py check            # all files agree
    python scripts/release_clients.py check 0.2.0      # ... and equal 0.2.0 (CI, from the tag)
    python scripts/release_clients.py bump 0.2.0       # write 0.2.0 everywhere

The server's minimum client versions (config/platform-config.yaml,
``clients.min_versions``) are separate: raise them only when a server change
breaks older clients, after the new clients are on PyPI.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "packages"
VERSION = re.compile(r"\d+\.\d+\.\d+")

# (file, pattern with one group around the version)
PLACES = [
    (PKG / "aita-format/pyproject.toml", r'^version = "([^"]+)"'),
    (PKG / "aita-format/src/aita_format/__init__.py", r'^__version__ = "([^"]+)"'),
    (PKG / "aita-client/pyproject.toml", r'^version = "([^"]+)"'),
    (PKG / "aita-client/pyproject.toml", r'"aita-format==([^"]+)"'),
    (PKG / "aita-client/src/aita/version.py", r'^__version__ = "([^"]+)"'),
    (PKG / "jupyterlab-aita/pyproject.toml", r'^version = "([^"]+)"'),
    (PKG / "jupyterlab-aita/pyproject.toml", r'"aita-client==([^"]+)"'),
    (PKG / "jupyterlab-aita/jupyterlab_aita/__init__.py", r'^__version__ = "([^"]+)"'),
    (PKG / "jupyterlab-aita/package.json", r'^  "version": "([^"]+)"'),
]


def found() -> list[tuple[Path, str, str]]:
    out = []
    for path, pat in PLACES:
        m = re.search(pat, path.read_text(encoding="utf-8"), re.M)
        if not m:
            raise SystemExit(f"{path.relative_to(ROOT)}: no version matching {pat!r}")
        out.append((path, pat, m[1]))
    return out


def check(want: str | None = None) -> int:
    rows = found()
    versions = {v for _, _, v in rows}
    want = want or (versions.pop() if len(versions) == 1 else None)
    bad = [(p, v) for p, _, v in rows if v != want]
    for p, v in bad:
        print(f"{p.relative_to(ROOT)}: {v} (expected {want})", file=sys.stderr)
    if bad or not want:
        print("Versions disagree. Fix with: python scripts/release_clients.py bump X.Y.Z", file=sys.stderr)
        return 1
    json.loads((PKG / "jupyterlab-aita/package.json").read_text())  # still valid JSON
    print(f"All notebook-client packages are at {want}.")
    return 0


def bump(new: str) -> int:
    if not VERSION.fullmatch(new):
        raise SystemExit(f"{new!r} is not X.Y.Z")
    for path, pat, _ in found():
        text = path.read_text(encoding="utf-8")
        m = re.search(pat, text, re.M)
        path.write_text(text[: m.start(1)] + new + text[m.end(1):], encoding="utf-8")
    return check(new)


def main(argv: list[str]) -> int:
    if len(argv) >= 1 and argv[0] == "check" and len(argv) <= 2:
        return check(argv[1] if len(argv) == 2 else None)
    if len(argv) == 2 and argv[0] == "bump":
        return bump(argv[1])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
