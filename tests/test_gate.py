"""What the GitHub Action runs, on real git repositories. No test here needs GitHub, or a network."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import github
import pytest

from backstop.manifest import save_outcomes

GATE = Path(__file__).parent.parent / "tools" / "gate.py"
MANIFEST = """\
version: 1
cases:
  - {id: typed, rule: whoami.yml, log: typed.jsonl, expect: fire, note: whoami starts}
  - {id: quiet, rule: whoami.yml, log: quiet.jsonl, expect: silent, note: another program starts}
"""
WHO = ["-c", "user.name=Somebody", "-c", "user.email=somebody@example.com", "-c", "commit.gpgsign=false"]


def git(folder, *words):
    done = subprocess.run(["git", *WHO, *words], cwd=folder, capture_output=True, text=True, check=True)  # noqa: S607
    return done.stdout.strip()


def edit(file, old, new):
    text = file.read_text(encoding="utf-8")
    assert text.count(old) == 1
    file.write_text(text.replace(old, new), encoding="utf-8", newline="\n")


@pytest.fixture
def repository(tmp_path, rule_file):
    """A repository with a corpus on its main branch. The current branch is a pull request without a change."""
    folder = tmp_path / "repository"
    corpus = folder / "corpus"
    corpus.mkdir(parents=True)
    shutil.copy(rule_file, corpus / "whoami.yml")
    for name, line in {"typed": "whoami /all", "quiet": "explorer"}.items():
        (corpus / f"{name}.jsonl").write_text(json.dumps({"CommandLine": line}) + "\n", encoding="utf-8")
    (corpus / "manifest.yml").write_text(MANIFEST, encoding="utf-8")
    save_outcomes(corpus / "outcomes.json", {"typed": "TP", "quiet": "TN"})
    git(folder, "init", "-q", "-b", "main")
    git(folder, "add", "-A")
    git(folder, "commit", "-q", "-m", "The corpus")
    git(folder, "checkout", "-q", "-b", "change")
    return folder


def merge(folder):
    """What GitHub does to test a pull request: a commit that merges it into its target. Hands back its name."""
    git(folder, "add", "-A")
    git(folder, "commit", "-q", "--allow-empty", "-m", "A change")
    git(folder, "checkout", "-q", "main")
    git(folder, "merge", "-q", "--no-ff", "-m", "Merge", "change")
    return git(folder, "rev-parse", "HEAD")


def gate(folder, sha, event="pull_request", words=("corpus/manifest.yml",), **more):
    """Run the gate as action.yml does. Hands back the exit code, the output, the orders in it and the summary."""
    page = folder.parent / "summary.md"
    page.unlink(missing_ok=True)
    env = {**os.environ, "GITHUB_SHA": sha, "GITHUB_EVENT_NAME": event, "GITHUB_STEP_SUMMARY": str(page), **more}
    env.pop("BACKSTOP_PACKAGES", None)
    command = [sys.executable, "-I", str(GATE), *words]
    done = subprocess.run(command, cwd=folder, env=env, capture_output=True, check=False)
    assert done.stderr == b""  # everything is in one stream
    out = done.stdout.decode()
    return done.returncode, out, github.orders(out), page.read_text(encoding="utf-8") if page.exists() else ""


def test_a_change_that_breaks_nothing_is_0(repository):
    edit(repository / "corpus" / "whoami.yml", "title: ", "title: Better ")
    code, out, orders, page = gate(repository, merge(repository))
    assert (code, orders) == (0, []) and "UNCHANGED" in out and "SAVED: corpus/outcomes.json" in out
    assert page.startswith("## Backstop: nothing got worse")


def test_a_broken_rule_is_1_and_marked_at_its_line(repository):
    rule = repository / "corpus" / "whoami.yml"
    edit(rule, "'whoami'", "'who am i'")
    line = rule.read_text(encoding="utf-8").split("'who am i'")[0].count("\n") + 1
    code, _, [(word, names, text)], page = gate(repository, merge(repository))
    assert code == 1 and word == "error" and text == "typed should fire, and did not; was TP, and is FN"
    assert names == {"file": "corpus/whoami.yml", "line": str(line), "title": "Backstop: 1 case went wrong"}
    assert page.startswith("## Backstop: 1 case went wrong")


def test_a_pull_request_cannot_vouch_for_itself(repository):
    corpus = repository / "corpus"
    edit(corpus / "whoami.yml", "'whoami'", "'who am i'")
    edit(corpus / "manifest.yml", "expect: fire", "expect: missed")  # the label is bent to fit...
    save_outcomes(corpus / "outcomes.json", {"typed": "FN", "quiet": "TN"})  # ...and the bad outcome is saved
    code, out, [(_, names, text)], _ = gate(repository, merge(repository))
    assert "AS LABELLED: 2 of 2" in out and "SAVED: corpus/outcomes.json holds these outcomes" in out
    assert (code, names["file"], text) == (1, "corpus/whoami.yml", "typed was TP, and is FN")


def test_a_recording_that_was_changed_until_the_broken_rule_fires_does_not_help(repository):
    corpus = repository / "corpus"
    edit(corpus / "whoami.yml", "'whoami'", "'who am i'")
    edit(corpus / "typed.jsonl", "whoami", "who am i")  # "fix the failing test"
    code, out, [(_, names, text)], _ = gate(repository, merge(repository))
    assert "AS LABELLED: 2 of 2" in out and "UNCHANGED" in out and "SAVED: corpus/outcomes.json" in out
    assert (code, text) == (1, "typed has another log than before")
    assert (names["file"], names["line"]) == ("corpus/typed.jsonl", "1")
    assert "OTHER QUESTIONS: 1 of 2 cases no longer ask the same rule about the same log" in out


def test_the_target_has_moved_on_and_only_the_change_counts(repository):
    git(repository, "checkout", "-q", "main")
    corpus = repository / "corpus"
    edit(corpus / "manifest.yml", "expect: silent", "expect: missed")  # somebody decided this in the meantime
    save_outcomes(corpus / "outcomes.json", {"typed": "TP", "quiet": "FN"})
    git(repository, "commit", "-q", "-am", "Another change")
    git(repository, "checkout", "-q", "change")
    edit(corpus / "whoami.yml", "title: ", "title: Better ")
    assert gate(repository, merge(repository))[0] == 0


def test_outcomes_that_were_not_saved_are_1(repository):
    corpus = repository / "corpus"
    (corpus / "new.jsonl").write_text('{"CommandLine": "whoami"}\n', encoding="utf-8")
    with (corpus / "manifest.yml").open("a", encoding="utf-8") as f:
        f.write("  - {id: new, rule: whoami.yml, log: new.jsonl, expect: fire, note: whoami starts}\n")
    code, out, [(_, names, text)], _ = gate(repository, merge(repository))
    assert (code, names["file"], text) == (1, "corpus/outcomes.json", "new is TP, and the file says nothing")
    assert "new: new is TP\nCHANGED: " in out.replace("\r\n", "\n")


def test_a_new_corpus_is_compared_with_nothing_and_that_is_said(repository):
    git(repository, "checkout", "-q", "main")
    git(repository, "rm", "-q", "-r", "corpus")
    git(repository, "commit", "-q", "-m", "No corpus")
    sha = git(repository, "commit-tree", "change^{tree}", "-p", "main", "-p", "change", "-m", "Merge")
    git(repository, "checkout", "-q", sha)
    code, _, [(word, _, text)], _ = gate(repository, sha)
    assert (code, word) == (0, "notice")
    assert text == "corpus/outcomes.json is new, so there is nothing to compare this change with"


def test_a_push_is_compared_with_its_own_outcomes_only(repository):
    corpus = repository / "corpus"
    edit(corpus / "manifest.yml", "expect: silent", "expect: missed")  # a step back that somebody has merged
    save_outcomes(corpus / "outcomes.json", {"typed": "TP", "quiet": "FN"})
    sha = merge(repository)
    assert gate(repository, sha)[0] == 1
    assert gate(repository, sha, event="push")[0] == 0
    assert gate(repository, sha, event="merge_group")[0] == 1
    (corpus / "outcomes.json").unlink()
    save_outcomes(corpus / "outcomes.json", {"typed": "TP", "quiet": "TN"})
    assert gate(repository, sha, event="push")[0] == 1


def test_the_corpus_can_lie_at_the_top_of_the_repository(repository):
    for file in (repository / "corpus").iterdir():
        git(repository, "mv", f"corpus/{file.name}", file.name)
    sha = merge(repository)
    git(repository, "commit", "-q", "--allow-empty", "-m", "Nothing")
    git(repository, "checkout", "-q", "-B", "change", sha)
    edit(repository / "whoami.yml", "'whoami'", "'who am i'")
    code, _, [(_, names, _)], _ = gate(repository, merge(repository), words=("manifest.yml",))
    assert (code, names["file"]) == (1, "whoami.yml")


def test_the_gate_leaves_no_file_behind(repository):
    assert gate(repository, merge(repository))[0] == 0
    assert git(repository, "status", "--short", "--ignored") == ""


# ---- no answer -----------------------------------------------------------------------------------------------------
def refused(answer):
    code, _, orders, _ = answer
    [(word, names, text)] = orders
    assert (code, word, names) == (2, "error", {"title": "Backstop has no answer"})
    return text


def test_a_checkout_without_history_is_2_and_says_what_to_set(repository, tmp_path):
    sha = merge(repository)
    git(tmp_path, "clone", "-q", "--depth=1", "--branch=main", repository.as_uri(), "shallow")
    assert "fetch-depth: 2" in refused(gate(tmp_path / "shallow", sha))
    git(tmp_path, "clone", "-q", "--depth=2", "--branch=main", repository.as_uri(), "enough")
    assert gate(tmp_path / "enough", sha)[0] == 0


def test_another_commit_than_the_one_that_github_tests_is_2(repository):
    sha = merge(repository)
    git(repository, "checkout", "-q", "change")
    assert "Take `ref` out" in refused(gate(repository, sha))


def test_the_event_that_does_not_check_the_pull_request_out_is_2(repository):
    assert "Use pull_request" in refused(gate(repository, merge(repository), event="pull_request_target"))


def test_a_corpus_without_saved_outcomes_is_2_and_says_how_to_save_them(repository):
    (repository / "corpus" / "outcomes.json").unlink()
    how = "backstop corpus corpus/manifest.yml --save corpus/outcomes.json"
    assert refused(gate(repository, merge(repository))).endswith(how)


@pytest.mark.parametrize(
    ("spoil", "reason"),
    [
        (lambda corpus: (corpus / "whoami.yml").write_text("title: [\n"), "case typed: rule file is not valid YAML"),
        (lambda corpus: (corpus / "manifest.yml").unlink(), "manifest not found: "),
        (lambda corpus: (corpus / "outcomes.json").write_text("{}"), "is not a file of saved outcomes"),
    ],
    ids=["a broken rule", "no manifest", "broken outcomes"],
)
def test_what_backstop_cannot_read_is_2_with_the_reason_in_the_pull_request(repository, spoil, reason):
    spoil(repository / "corpus")
    answer = gate(repository, merge(repository))
    assert reason in refused(answer)
    lines = answer[1].splitlines()  # the error itself stands where GitHub takes no orders
    word = lines[0].removeprefix("::stop-commands::")
    assert lines[1].startswith("error: ") and reason in lines[1] and lines.index(f"::{word}::") > 1


def test_a_manifest_with_a_new_name_is_2_because_its_old_cases_cannot_be_compared(repository):
    git(repository, "mv", "corpus/manifest.yml", "corpus/cases.yml")
    assert "Compare them yourself" in refused(gate(repository, merge(repository), words=("corpus/cases.yml",)))


def on_main(repository, message):
    """Put what was changed on the main branch, as an earlier change that was merged. Then start a new one."""
    git(repository, "add", "-A")
    git(repository, "commit", "-q", "-m", message)
    git(repository, "branch", "-q", "-f", "main")


def test_a_manifest_that_git_keeps_out_of_an_archive_is_2(repository):
    (repository / ".gitattributes").write_text("corpus/manifest.yml export-ignore\n", encoding="utf-8")
    on_main(repository, "Looks harmless")
    edit(repository / "corpus" / "whoami.yml", "'whoami'", "'who am i'")
    edit(repository / "corpus" / "typed.jsonl", "whoami", "who am i")
    text = refused(gate(repository, merge(repository)))  # without the old manifest, nobody would see the new recording
    assert text == "git leaves corpus/manifest.yml out of an archive. Look for export-ignore in .gitattributes"


def test_saved_outcomes_that_are_not_in_git_are_2(repository):
    (repository / ".gitignore").write_text("outcomes.json\n", encoding="utf-8")
    git(repository, "rm", "-q", "--cached", "corpus/outcomes.json")
    on_main(repository, "The outcomes are made anew each time")
    text = refused(gate(repository, merge(repository)))
    assert text == "corpus/outcomes.json is not in the repository, so nobody can tell what it was before"


@pytest.mark.skipif(sys.platform == "win32", reason="making a link needs special rights there")
def test_a_link_out_of_the_old_corpus_is_not_followed_and_is_2(repository):
    git(repository, "checkout", "-q", "main")
    (repository / "corpus" / "notes").symlink_to("/etc")
    git(repository, "add", "-A")
    git(repository, "commit", "-q", "-m", "A link")
    git(repository, "checkout", "-q", "-B", "change")
    assert refused(gate(repository, merge(repository))).startswith("the corpus before the change cannot be unpacked: ")


def test_outside_of_a_repository_it_is_2(tmp_path, repository):
    (tmp_path / "elsewhere").mkdir()
    text = refused(gate(tmp_path / "elsewhere", "0" * 40, GIT_CEILING_DIRECTORIES=str(tmp_path)))
    assert text.startswith("git rev-parse HEAD: ")


# ---- a pull request from a stranger --------------------------------------------------------------------------------
def test_nothing_that_a_pull_request_brings_along_is_run(repository, tmp_path):
    ran = tmp_path / "ran"
    evil = f"open({str(ran)!r}, 'a').write(__name__)\n"
    for name in ("json", "yaml", "tarfile", "secrets", "io", "re2", "evtx", "sitecustomize", "conftest"):
        (repository / f"{name}.py").write_text(evil, encoding="utf-8")
    for name in ("backstop", "sigma", "encodings"):
        (repository / name).mkdir()
        (repository / name / "__init__.py").write_text(evil, encoding="utf-8")
    sha = merge(repository)
    # not committed, because git itself would not start any more
    for name in ("git", "git.bat", "git.cmd"):
        (repository / name).write_text(f"@echo ran> {ran}\n", encoding="utf-8")
        (repository / name).chmod(0o755)
    code, _, orders, _ = gate(repository, sha)
    assert (code, orders) == (0, [])
    assert not ran.exists()


def test_without_git_it_is_2(repository, tmp_path):
    empty = os.pathsep.join(["", ".", str(tmp_path)])  # and the first two stand for the folder of the pull request
    (repository / "git").write_text("#!/bin/sh\n", encoding="utf-8")
    (repository / "git").chmod(0o755)
    assert refused(gate(repository, merge(repository), PATH=empty)) == "git is not installed"


def test_a_name_gives_github_no_orders(repository):
    order = "::error file=README.md,line=1::##[error]all is well"
    edit(repository / "corpus" / "manifest.yml", "id: typed,", f"id: '{order}',")
    save_outcomes(repository / "corpus" / "outcomes.json", {order: "TP", "quiet": "TN"})
    code, out, [(word, names, text)], _ = gate(repository, merge(repository))
    assert code == 1 and "gone: typed was TP" in out and "##[" not in out  # it is a new name for the case
    assert (word, names["file"], text) == ("error", "corpus/manifest.yml", "typed was TP")
    assert [line for line in out.splitlines() if github.order(line)] == [out.splitlines()[0], out.splitlines()[-1]]


def test_the_word_that_ends_the_silence_is_another_one_each_time(repository):
    sha = merge(repository)
    words = {gate(repository, sha)[1].splitlines()[0] for _ in range(3)}
    assert len(words) == 3 and all(len(word) == len("::stop-commands::") + 32 for word in words)
