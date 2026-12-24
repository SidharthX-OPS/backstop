"""The two files of a release: builds them, looks into them, and tries them in an empty environment, as a user would.

usage: python tools/package.py check TAG       does TAG name the version that the code and the changelog name?
       python tools/package.py build FOLDER    build the wheel and the source archive into a new folder
       python tools/package.py try WHAT        install WHAT, and run it on the corpus of this repository

WHAT is a folder with a wheel, a tag such as v0.1.0, or an address such as git+https://github.com/SidharthX-OPS/backstop.
With a tag, the package comes from PyPI.
"""

import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAME = "backstop-detect"
PARTS = ("pyproject.toml", "README.md", "LICENSE", "src/backstop")  # all that goes into the package
RULE = """\
title: Whoami
logsource: {category: process_creation, product: windows}
detection: {selection: {CommandLine|contains: whoami}, condition: selection}
"""


def version() -> str:
    """The version that the code names."""
    code = (ROOT / "src" / "backstop" / "__init__.py").read_text(encoding="utf-8")
    [found] = re.findall(r'^__version__ = "(.+)"$', code, re.M)
    return found


def newest() -> str:
    """The version at the top of the changelog."""
    return re.findall(r"^## (\S+)", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.M)[0]


def check(tag: str) -> None:
    if not tag == f"v{version()}" == f"v{newest()}":
        sys.exit(f"the tag is {tag}, the code says {version()}, and the changelog says {newest()}")
    print(f"{tag}: the code and the changelog name the same version")


def run(*command: object, cwd: str | None = None) -> str:
    """Run a program, and hand back what it printed. If it fails, this script ends."""
    words = [str(word) for word in command]
    done = subprocess.run(words, cwd=cwd, capture_output=True, text=True, check=False)  # noqa: S603 - our own words
    if done.returncode != 0:
        sys.exit(f"{' '.join(words)}\nended with {done.returncode}:\n{done.stdout}{done.stderr}")
    return done.stdout


def build(folder: Path) -> None:
    """Build in a copy that holds the parts of the package and nothing else. So no file that lies around gets in."""
    folder.mkdir()  # it has to be new: whatever lies in it is published
    with tempfile.TemporaryDirectory() as place:
        for part in PARTS:
            target = Path(place, part)
            target.parent.mkdir(parents=True, exist_ok=True)
            if (ROOT / part).is_dir():
                shutil.copytree(ROOT / part, target, ignore=shutil.ignore_patterns("__pycache__"))
            else:
                shutil.copy(ROOT / part, target)
        out = str(folder.resolve())
        code = f"from setuptools import build_meta as b; b.build_wheel({out!r}); b.build_sdist({out!r})"
        run(sys.executable, "-c", code, cwd=place)

    modules = {file.name for file in (ROOT / "src" / "backstop").glob("*.py")}
    [wheel], [source] = folder.glob("*.whl"), folder.glob("*.tar.gz")
    with zipfile.ZipFile(wheel) as files:
        inside = {name for name in files.namelist() if ".dist-info/" not in name}
    with tarfile.open(source) as files:
        found = {file.name.split("/", 1)[1] for file in files if file.isfile() and ".egg-info/" not in file.name}
    if inside != {f"backstop/{name}" for name in modules}:
        sys.exit(f"{wheel.name} holds something else than the code: {sorted(inside)}")
    made = {"PKG-INFO", "setup.cfg"}  # setuptools adds these two
    if found - made != {*PARTS[:-1], *(f"src/backstop/{name}" for name in modules)}:
        sys.exit(f"{source.name} holds something else than the package: {sorted(found)}")
    for file in (wheel, source):
        print(f"{file.name}: {file.stat().st_size // 1000} KB, {len(modules)} modules")


def install(python: Path, what: str) -> None:
    """Install a wheel with the packages of the lock. A tag or an address is installed as a user does it: with whatever
    PyPI hands out."""
    pip = (python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check")
    if Path(what).is_dir():
        [wheel] = Path(what).glob("*.whl")
        run(*pip, "--require-hashes", "-r", ROOT / "requirements-run.lock")
        run(*pip, "--no-deps", wheel)
        return
    name = what if what.startswith("git+") else f"{NAME}=={what.removeprefix('v')}"
    for _ in range(20):  # right after an upload, PyPI needs a moment to show it
        if subprocess.run([*map(str, pip), name], check=False).returncode == 0:  # noqa: S603
            return
        time.sleep(15)
    sys.exit(f"{name} cannot be installed")


def attempt(what: str) -> None:
    sys.path.insert(0, str(ROOT / "tests"))
    from evtx_files import process_start, windows_log

    with tempfile.TemporaryDirectory() as place:
        here = Path(place).resolve()
        venv.create(here / "env", with_pip=True)
        programs = here / "env" / ("Scripts" if os.name == "nt" else "bin")
        install(programs / "python", what)
        run(programs / "python", "-m", "pip", "check")  # every package has the packages that it asks for
        backstop = programs / "backstop"
        said = run(backstop, "--version")
        if said.strip() != f"backstop {version()}":
            sys.exit(f"this is {said.strip()}, and not {version()}")
        shutil.copytree(ROOT / "corpus", here / "corpus")
        outcomes = here / "corpus" / "outcomes.json"
        said = run(backstop, "corpus", here / "corpus" / "manifest.yml", "--against", outcomes, "--same-as", outcomes)
        if "AS LABELLED: 28 of 28 cases" not in said:
            sys.exit(said)
        (here / "whoami.yml").write_text(RULE, encoding="utf-8")
        started = [process_start("C:\\Windows\\System32\\whoami.exe", CommandLine="whoami /all")]
        run(backstop, "test", here / "whoami.yml", windows_log(here / "log.evtx", started))  # 0 says that it fired
    print(f"{what}: installed into an empty environment, and it gives the right answers")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("check", "build", "try"):
        sys.exit(__doc__)
    if sys.argv[1] == "build":
        build(Path(sys.argv[2]))
    else:
        {"check": check, "try": attempt}[sys.argv[1]](sys.argv[2])
