"""requirements.lock names every package that is installed: one version, and the fingerprints of its files."""

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).parent.parent
ENTRIES = re.split(r"\n(?=[A-Za-z0-9])", (ROOT / "requirements.lock").read_text(encoding="utf-8"))
PINNED = {entry.split("==")[0]: entry for entry in ENTRIES if "==" in entry.splitlines()[0]}


def plain(requirement):
    """The name in a line such as "pysigma>=2.5,<3" or "types-PyYAML", in the spelling of the lock."""
    return re.sub(r"[-_.]+", "-", re.match(r"[A-Za-z0-9_.-]+", requirement).group()).lower()


def test_the_lock_names_every_package_that_pyproject_asks_for():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    asked = project["dependencies"] + project["optional-dependencies"]["dev"]
    assert [line for line in asked if plain(line) not in PINNED] == []


def test_every_package_of_the_lock_has_a_fingerprint():
    assert len(PINNED) > 20
    assert [name for name, entry in PINNED.items() if "--hash=sha256:" not in entry] == []
