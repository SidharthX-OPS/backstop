"""The examples of the README are run here. What they show is what the tool prints."""

import re
import shutil
from pathlib import Path

import pytest

from backstop import __version__
from backstop.cli import build_parser, main
from backstop.readers import load_yaml

ROOT = Path(__file__).parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
CORPUS_README = (ROOT / "corpus" / "README.md").read_text(encoding="utf-8")


def shown_after(command):
    """The lines that the README shows below `$ command`."""
    [block] = re.findall(rf"```\n\$ {re.escape(command)}\n(.*?)\n```", README, re.S)
    return block.splitlines()


@pytest.fixture
def copy(tmp_path, monkeypatch):
    """A copy of the corpus, in a folder that the test stands in. Hands back the path of the copy."""
    shutil.copytree(ROOT / "corpus", tmp_path / "corpus")
    monkeypatch.chdir(tmp_path)
    return tmp_path / "corpus"


def test_the_first_example_is_what_the_tool_prints(copy, capsys):
    assert main(["corpus", "corpus/manifest.yml"]) == 0
    assert capsys.readouterr().out.splitlines() == shown_after("backstop corpus corpus/manifest.yml")


def test_the_second_example_is_what_the_tool_prints_about_the_change(copy, capsys):
    rule = copy / "rules" / "minint_command_line.yml"
    text = rule.read_text(encoding="utf-8")
    assert text.count("' add '") == 1
    rule.write_text(text.replace("' add '", "'reg add'"), encoding="utf-8")
    assert main(["corpus", "corpus/manifest.yml", "--against", "corpus/outcomes.json"]) == 1
    out = capsys.readouterr().out.splitlines()
    wanted = shown_after("backstop corpus corpus/manifest.yml --against corpus/outcomes.json")
    assert out[-3:] == wanted and "NOT AS LABELLED: 2 of 28 cases" in out[-4]


@pytest.mark.parametrize("text", [README, CORPUS_README], ids=["README.md", "corpus/README.md"])
def test_every_command_and_option_that_is_named_exists(text):
    [commands] = [action.choices for action in build_parser()._actions if action.dest == "command"]
    named = re.findall(r"backstop (corpus|test|count|seed|[a-z]+) [\w./-]+\.\w+[^\n`#]*", text)
    assert named and set(named) <= set(commands)
    for line in re.findall(r"^(?:\$ )?backstop ([^#\n]*)", text, re.M):
        name, *words = line.split()
        options = {option for action in commands[name]._actions for option in action.option_strings}
        assert [word for word in words if word.startswith("--") and word not in options] == []


def test_the_table_of_the_corpus_says_what_the_run_says():
    rows = re.findall(r"^\| `(\w+)` \|.*?\| (\d) of (\d) \|.*\|$", CORPUS_README, re.M)
    printed = "\n".join(shown_after("backstop corpus corpus/manifest.yml"))
    counted = re.findall(r"rules/(\w+)\.yml, \d+ cases, TP (\d), FN (\d)", printed)
    assert sorted(rows) == sorted((name, tp, str(int(tp) + int(fn))) for name, tp, fn in counted)


def test_the_workflow_in_the_readme_is_one_that_works():
    [text] = re.findall(r"```yaml\n(.*?)```", README, re.DOTALL)
    workflow = load_yaml(text)
    assert workflow[True] == "pull_request"  # YAML reads the key `on` as the value true
    assert workflow["permissions"] == {"contents": "read"}
    [job] = workflow["jobs"].values()
    [checkout, action] = job["steps"]
    assert job["timeout-minutes"] == 10 and checkout["with"] == {"fetch-depth": 2}
    inputs = load_yaml((ROOT / "action.yml").read_text(encoding="utf-8"))["inputs"]
    assert action["uses"].startswith("SidharthX-OPS/backstop@") and action["with"].keys() <= inputs.keys()


# every version in the changelog, the newest first, and whether it says "(not released yet)"
VERSIONS = re.findall(r"^## (\S+)(.*)$", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.M)


def test_the_code_has_the_version_at_the_top_of_the_changelog():
    assert {rest for _, rest in VERSIONS[1:]} <= {""} and VERSIONS[0][1] in ("", " (not released yet)")
    version, waiting = VERSIONS[0]
    assert __version__ == (f"{version}.dev0" if waiting else version)


def test_the_readme_names_the_newest_release_and_never_one_that_does_not_exist():
    released = [version for version, waiting in VERSIONS if not waiting]
    [action] = re.findall(r"uses: SidharthX-OPS/backstop@(\S+)", README)
    installs = re.findall(r"pip install (\S+)\n", README)
    if released:
        assert action == f"v{released[0]}" and installs == ["backstop-detect"]
    else:  # somebody else could still take the name on PyPI, so nobody must be sent there
        assert action == "main" and installs == ["git+https://github.com/SidharthX-OPS/backstop"]


def test_every_link_in_the_readme_is_whole_and_leads_to_a_file():
    links = re.findall(r"\]\(([^)]+)\)", README)  # PyPI shows the README as well, and knows no other file
    here = "https://github.com/SidharthX-OPS/backstop/blob/main/"
    assert [link for link in links if not link.startswith("https://")] == []
    files = [ROOT / link.removeprefix(here) for link in links if link.startswith(here)]
    assert len(files) >= 5 and [file for file in files if not file.is_file()] == []


def test_the_readme_names_the_systems_that_the_build_tests():
    build = load_yaml((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    matrix = build["jobs"]["test"]["strategy"]["matrix"]
    assert matrix == {"os": ["ubuntu-latest", "windows-latest"], "python-version": ["3.11", "3.14"]}
    assert "It needs Python 3.11 or newer, and the build tests it on Linux and Windows." in README


def test_the_action_installs_as_many_packages_as_the_threat_model_says():
    names = re.findall(r"^[\w.-]+==", (ROOT / "requirements-run.lock").read_text(encoding="utf-8"), re.M)
    model = (ROOT / "docs" / "THREAT-MODEL.md").read_text(encoding="utf-8")
    assert f"installs the {len(names)} packages that are needed to run" in model
