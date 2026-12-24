"""Two locks name every package that is installed: one version, and the fingerprints of its files. requirements.lock is
for working on Backstop, and requirements-run.lock holds the part of it that is needed to run it."""

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).parent.parent


def entries(name):
    """The name of every package in a lock -> its version and its fingerprints."""
    parts = re.split(r"\n(?=[A-Za-z0-9])", (ROOT / name).read_text(encoding="utf-8"))
    return {part.split("==")[0]: re.sub(r"\n +#.*", "", part).strip() for part in parts if "==" in part.splitlines()[0]}


PINNED = entries("requirements.lock")
TO_RUN = entries("requirements-run.lock")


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


def test_the_lock_for_running_names_the_same_files_and_none_of_the_tools():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert [line for line in project["dependencies"] if plain(line) not in TO_RUN] == []
    assert [name for name, entry in TO_RUN.items() if PINNED.get(name) != entry] == []
    assert not TO_RUN.keys() & {"pytest", "hypothesis", "mypy", "ruff", "setuptools"}
