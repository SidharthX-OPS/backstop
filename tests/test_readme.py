"""The examples of the README are run here. What they show is what the tool prints."""

import re
import shutil
from pathlib import Path

import pytest

from backstop.cli import build_parser, main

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
