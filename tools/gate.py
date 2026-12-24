"""What the GitHub Action runs. It asks git for the corpus as it was before the change, lets Backstop compare, and hands
GitHub the places to mark.

usage, in action.yml: python -I tools/gate.py MANIFEST

The folder that it runs in holds the files of a pull request, and those may come from a stranger. They are read, and
nothing in there is ever run: no module, and no program.
"""

import io
import os
import secrets
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

# With -I, Python takes modules from its own folders only. Here are two more: the code of the action, and the packages
# that it installed. An empty name must not get in, because it would stand for the folder of the pull request
sys.path[:0] = filter(None, [str(Path(__file__).resolve().parent.parent / "src"), os.environ.get("BACKSTOP_PACKAGES")])

from backstop.cli import main as backstop  # noqa: E402
from backstop.report import in_order, mark  # noqa: E402


class NoAnswer(Exception):
    """The question cannot be asked. The text says what has to change."""


def program(name: str) -> str:
    """The full path of a program, from the folders that PATH names. Windows would look in the current folder first."""
    file = f"{name}.exe" if os.name == "nt" else name
    folders = [Path(folder) for folder in os.environ["PATH"].split(os.pathsep)]
    found = [str(folder / file) for folder in folders if folder.is_absolute() and (folder / file).is_file()]
    if not found:
        raise NoAnswer(f"{name} is not installed")
    return found[0]


def git(*words: str) -> bytes:
    """What git answers."""
    done = subprocess.run([program("git"), *words], capture_output=True, check=False)  # noqa: S603 - see above
    if done.returncode != 0:
        raise NoAnswer(f"git {' '.join(words)}: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


def holds(commit: str, file: Path) -> bool:
    """Is this file part of a commit?"""
    return git("ls-tree", "--name-only", commit, "--", file.as_posix()) != b""


def before(manifest: Path, outcomes: Path, folder: Path) -> Path | None:
    """The saved outcomes as they were before this change, with the corpus around them. None if there were none.

    GitHub checks out a commit that merges the pull request into its target, and the first parent of that commit is the
    target alone. The outcomes that a pull request brings along prove nothing: whoever breaks a rule can save them too.
    """
    if git("rev-parse", "HEAD").decode().strip() != os.environ["GITHUB_SHA"]:
        raise NoAnswer("this is not the commit that GitHub made to test the change. Take `ref` out of actions/checkout")
    if not git("rev-list", "--first-parent", "--max-count=1", "--skip=1", "HEAD"):
        raise NoAnswer("the state before the change is not here. Give actions/checkout the setting `fetch-depth: 2`")
    if not holds("HEAD", outcomes):  # git ignores it, or it belongs to another repository inside this one
        raise NoAnswer(f"{outcomes.as_posix()} is not in the repository, so nobody can tell what it was before")
    if not holds("HEAD^1", outcomes):
        return None
    if not holds("HEAD^1", manifest):
        raise NoAnswer(f"{manifest.as_posix()} was not there before, and saved outcomes were. Compare them yourself")
    with tarfile.open(fileobj=io.BytesIO(git("archive", "HEAD^1", "--", outcomes.parent.as_posix()))) as files:
        try:
            files.extractall(folder, filter="data")
        except (tarfile.TarError, OSError) as e:  # such as a link that leads out of the corpus
            raise NoAnswer(f"the corpus before the change cannot be unpacked: {e}") from e
    for file in (outcomes, manifest):
        if not (folder / file).is_file():
            why = "Look for export-ignore in .gitattributes"
            raise NoAnswer(f"git leaves {file.as_posix()} out of an archive. {why}")
    return folder / outcomes


def check(manifest: Path, folder: Path) -> int:
    """Run Backstop on the corpus, and print what GitHub is to mark. Returns the exit code of Backstop."""
    outcomes, marks = manifest.parent / "outcomes.json", folder / "marks"
    words = ["corpus", str(manifest), "--same-as", str(outcomes), "--marks", str(marks)]
    event = os.environ["GITHUB_EVENT_NAME"]
    if event == "pull_request_target":
        raise NoAnswer("on pull_request_target, the pull request is not what is checked out. Use pull_request")
    if manifest.is_file() and not outcomes.is_file():
        how = f"backstop corpus {manifest.as_posix()} --save {outcomes.as_posix()}"
        raise NoAnswer(f"there is no {outcomes.as_posix()}. Save the outcomes and commit them: {how}")
    if event in ("pull_request", "merge_group"):
        saved = before(manifest, outcomes, folder / "before")
        if saved is None:
            text = f"{outcomes.as_posix()} is new, so there is nothing to compare this change with"
            print(f"::notice title=Backstop::{in_order(text)}")
        else:
            words += ["--against", str(saved)]
    if "GITHUB_STEP_SUMMARY" in os.environ:
        words += ["--summary", os.environ["GITHUB_STEP_SUMMARY"]]
    # GitHub takes orders from what a program prints, and Backstop prints names that strangers chose. From here on it
    # takes none, until a word comes back that nobody can guess
    word = secrets.token_hex(16)
    print(f"::stop-commands::{word}", flush=True)
    try:
        code = backstop(words)
    finally:
        print(f"\n::{word}::")
    if marks.is_file():  # it is not there after a crash
        print(marks.read_text(encoding="utf-8"), end="")
    return code


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    os.dup2(sys.stdout.fileno(), sys.stderr.fileno())  # one stream, so that no error arrives after the word
    try:
        with tempfile.TemporaryDirectory() as folder:
            return check(Path(sys.argv[1]), Path(folder))
    except NoAnswer as e:
        print(mark("Backstop has no answer", [str(e)]), end="")
        return 2


if __name__ == "__main__":
    sys.exit(main())
