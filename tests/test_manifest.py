"""The two files of a corpus. Every way in which one of them can be wrong is refused, by the number and the id."""

import os
import subprocess

import pytest

from backstop.errors import DataLoadError
from backstop.manifest import Case, load_manifest, load_outcomes, save_outcomes

GOOD = """\
version: 1
cases:
  - id: one
    rule: rule.yml
    log: logs/one.jsonl
    expect: fire
    note: whoami starts
  - id: two
    rule: rule.yml
    log: logs/two.jsonl
    expect: silent
    note: another program
"""


@pytest.fixture
def corpus(tmp_path, rule_file):
    """A small corpus on disk: one rule, two logs. Hands back a function that writes the manifest and loads it."""
    (tmp_path / "logs").mkdir()
    rule_file.rename(tmp_path / "rule.yml")
    (tmp_path / "logs" / "one.jsonl").write_text('{"CommandLine": "whoami"}\n', encoding="utf-8")
    (tmp_path / "logs" / "two.jsonl").write_text('{"CommandLine": "cmd"}\n', encoding="utf-8")

    def load(text, encoding="utf-8"):
        manifest = tmp_path / "manifest.yml"
        manifest.write_text(text, encoding=encoding)
        return load_manifest(manifest)

    return load


def test_a_manifest_becomes_cases(corpus, tmp_path):
    rule, logs = tmp_path / "rule.yml", tmp_path / "logs"
    assert corpus(GOOD) == [
        Case(id="one", rule=rule, log=logs / "one.jsonl", expect="fire", note="whoami starts"),
        Case(id="two", rule=rule, log=logs / "two.jsonl", expect="silent", note="another program"),
    ]


def test_a_case_cannot_be_changed_after_it_was_loaded(corpus):
    with pytest.raises(AttributeError):
        corpus(GOOD)[0].expect = "silent"


def test_a_note_may_hold_any_letters(corpus):
    note = "whoami \u0936\u0941\u0930\u0942 \u0939\u094b\u0924\u093e \u0939\u0948, caf\u00e9"
    assert corpus(GOOD.replace("whoami starts", note))[0].note == note


# ---- a case that is wrong ------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("expect: fire", "expect: Fire", r"case 1 \(one\): expect must be fire, silent or missed, not 'Fire'"),
        ("expect: silent", "expect: yes", r"case 2 \(two\): expect must be text, and not empty. Found True"),
        ("    note: whoami starts\n", "", r"case 1 \(one\) has no note"),
        ("note: whoami starts", "note:", r"case 1 \(one\): note must be text, and not empty"),
        ("note: whoami starts", "note: '  '", r"case 1 \(one\): note must be text, and not empty"),
        ("  - id: one", "  - id: 1", "case 1: id must be text"),
        ("  - id: two", "  - id: one", r"case 2 \(one\): an earlier case has this id as well"),
        ("log: logs/two.jsonl", "log: logs/one.jsonl", r"case 2 \(two\) asks the same question as one"),
        ("    note: another", "    nota: another", r"case 2 \(two\) has a key that a case does not have: 'nota'"),
        ("    expect: fire\n", "    expect: fire\n    expect: silent\n", "not valid YAML.*'expect' is written twice"),
        ("rule: rule.yml\n    log: logs/one", "rule:\n    log: logs/one", r"case 1 \(one\): rule must be text"),
        ("  - id: one", "  - just some text\n  - id: one", "case 1 is not a case: a case has id, rule, log"),
    ],
    ids=[
        "a label in capitals",
        "a label that YAML reads as true",
        "no note",
        "an empty note",
        "a blank note",
        "an id that is a number",
        "an id twice",
        "a question twice",
        "a key misspelled",
        "a key twice",
        "an empty rule",
        "a text in place of a case",
    ],
)
def test_a_wrong_case_is_refused_by_its_number_and_its_id(corpus, old, new, message):
    assert GOOD.count(old) == 1
    with pytest.raises(DataLoadError, match=message):
        corpus(GOOD.replace(old, new))


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("  - id: one", '  - id: "one\\nAS LABELLED: 9 of 9 cases"', "case 1: id holds a control character"),
        ("note: whoami starts", 'note: "whoami\\tstarts"', r"case 1 \(one\): note holds a control character"),
        ("log: logs/one.jsonl", 'log: "logs/one.jsonl\\r"', r"case 1 \(one\): log holds a control character"),
    ],
    ids=["a line break in an id", "a tab in a note", "a carriage return in a path"],
)
def test_a_text_that_would_be_more_than_text_on_a_screen_is_refused(corpus, old, new, message):
    assert GOOD.count(old) == 1
    with pytest.raises(DataLoadError, match=message):
        corpus(GOOD.replace(old, new))


# ---- a manifest that is wrong --------------------------------------------------------------------------------------
@pytest.mark.parametrize("text", ["", "- a list\n", "just text\n", GOOD.replace("version: 1\n", "")])
def test_a_file_that_is_not_a_manifest_is_refused(corpus, text):
    with pytest.raises(DataLoadError, match="is not a manifest that this Backstop reads: it must say `version: 1`"):
        corpus(text)


@pytest.mark.parametrize("version", ["2", "true", "1.0", "'1'", "[1]"])
def test_only_the_number_1_is_version_1(corpus, version):
    with pytest.raises(DataLoadError, match="it must say `version: 1`"):
        corpus(GOOD.replace("version: 1", f"version: {version}"))


@pytest.mark.parametrize(
    "text",
    ["version: 1\n", "version: 1\ncases: none\n", "version: 1\ncases: []\n", GOOD + "case: more\n"],
    ids=["no cases", "cases is a text", "an empty list", "one more key"],
)
def test_a_manifest_that_checks_nothing_or_says_more_than_it_may_is_refused(corpus, text):
    with pytest.raises(DataLoadError, match="a manifest has a list of cases, and nothing else"):
        corpus(text)


def test_a_manifest_that_is_not_utf8_is_refused(corpus):
    with pytest.raises(DataLoadError, match="manifest cannot be read"):
        corpus(GOOD, encoding="utf-16")


def test_a_manifest_that_is_missing_or_a_folder_is_refused(tmp_path):
    with pytest.raises(DataLoadError, match="manifest not found"):
        load_manifest(tmp_path / "nope.yml")
    with pytest.raises(DataLoadError, match="manifest cannot be read"):
        load_manifest(tmp_path)


@pytest.mark.parametrize("name", ["three.jsonl", "THREE.EVTX"])
def test_a_log_that_no_case_names_is_refused(corpus, tmp_path, name):
    (tmp_path / "logs" / name).write_text("{}\n", encoding="utf-8")
    with pytest.raises(DataLoadError, match=f"{name} is a log in the corpus, and no case names it"):
        corpus(GOOD)


# ---- the paths -----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("path", "message"),
    [
        ("logs\\one.jsonl", "is written with a backslash"),
        ("logs/nope.jsonl", "log is not a file"),
        ("logs", "log is not a file"),
        ("x" * 5000, "log is not a file"),
        ("../logs/one.jsonl", "must lie below the folder of the manifest"),
        ("logs/../../one.jsonl", "must lie below the folder of the manifest"),
        ("/logs/one.jsonl", "must lie below the folder of the manifest"),
    ],
)
def test_a_path_must_name_a_file_below_the_manifest(corpus, path, message):
    with pytest.raises(DataLoadError, match=rf"case 1 \(one\): log.*{message.removeprefix('log ')}"):
        corpus(GOOD.replace("logs/one.jsonl", path))


def link_folder(link, target):
    """Make `link` a folder that is really the folder `target`. On Windows that is a junction, which anyone may make."""
    try:
        if os.name == "nt":
            command = ["cmd", "/c", "mklink", "/J", str(link), str(target)]
            subprocess.run(command, check=True, capture_output=True)
        else:
            link.symlink_to(target, target_is_directory=True)
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("this system does not let this user make a link")


def test_a_link_that_leads_out_of_the_corpus_is_refused(corpus, tmp_path, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    for name in ("one.jsonl", "two.jsonl"):
        (tmp_path / "logs" / name).rename(outside / name)  # the logs are moved out of the corpus...
    (tmp_path / "logs").rmdir()
    link_folder(tmp_path / "logs", outside)  # ...and a link stands where their folder stood
    with pytest.raises(DataLoadError, match=r"case 1 \(one\): log leads out of the folder of the manifest"):
        corpus(GOOD)


def test_a_link_that_stays_inside_the_corpus_is_followed(corpus, tmp_path):
    (tmp_path / "rules").mkdir()
    (tmp_path / "rule.yml").rename(tmp_path / "rules" / "rule.yml")
    link_folder(tmp_path / "r", tmp_path / "rules")
    assert len(corpus(GOOD.replace("rule: rule.yml", "rule: r/rule.yml"))) == 2


# ---- the saved outcomes --------------------------------------------------------------------------------------------
@pytest.fixture
def saved(tmp_path):
    """Hand a test a function that writes a file of saved outcomes, and hands back its path."""

    def write(text, encoding="utf-8"):
        p = tmp_path / "outcomes.json"
        p.write_text(text, encoding=encoding)
        return p

    return write


def test_outcomes_survive_being_saved(tmp_path):
    p = tmp_path / "outcomes.json"
    save_outcomes(p, {"b/02": "TN", "caf\u00e9/01": "TP"})
    assert load_outcomes(p) == {"b/02": "TN", "caf\u00e9/01": "TP"}
    assert p.read_bytes().isascii()


def test_saved_outcomes_are_sorted_and_have_one_case_on_a_line(tmp_path):
    save_outcomes(tmp_path / "outcomes.json", {"b/02": "TN", "a/01": "TP"})
    wanted = b'{\n  "outcomes": {\n    "a/01": "TP",\n    "b/02": "TN"\n  },\n  "version": 1\n}\n'
    assert (tmp_path / "outcomes.json").read_bytes() == wanted


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "file of saved outcomes cannot be read"),
        ("version: 1", "file of saved outcomes cannot be read"),
        ("[]", "is not a file of saved outcomes of version 1"),
        ('{"a": "TP"}', "is not a file of saved outcomes of version 1"),
        ('{"version": 2, "outcomes": {}}', "is not a file of saved outcomes of version 1"),
        ('{"version": true, "outcomes": {}}', "is not a file of saved outcomes of version 1"),
        ('{"version": 1, "outcomes": ["TP"]}', "is not a file of saved outcomes of version 1"),
        ('{"version": 1, "outcomes": {"a": "MAYBE"}}', "the outcome of a must be one of TP, FN, FP, TN, not 'MAYBE'"),
        ('{"version": 1, "outcomes": {"a": null}}', "the outcome of a must be one of TP, FN, FP, TN, not None"),
        ('{"version": 1, "outcomes": {"a": "TP", "a": "FN"}}', "the key 'a' is written twice"),
        ('{"version": 1, "outcomes": {"a\\nUNCHANGED": "TP"}}', "an id holds a control character"),
    ],
)
def test_a_file_that_is_nearly_one_of_saved_outcomes_is_refused(saved, text, message):
    with pytest.raises(DataLoadError, match=message):
        load_outcomes(saved(text))


def test_saved_outcomes_that_are_not_utf8_missing_or_a_folder_are_refused(saved, tmp_path):
    with pytest.raises(DataLoadError, match="file of saved outcomes cannot be read"):
        load_outcomes(saved('{"version": 1, "outcomes": {}}', encoding="utf-16"))
    with pytest.raises(DataLoadError, match="file of saved outcomes not found"):
        load_outcomes(tmp_path / "nope.json")
    with pytest.raises(DataLoadError, match="file of saved outcomes cannot be read"):
        load_outcomes(tmp_path)


def test_a_place_where_nothing_can_be_written_is_named(tmp_path):
    with pytest.raises(DataLoadError, match="the outcomes cannot be written to"):
        save_outcomes(tmp_path / "no-such-folder" / "outcomes.json", {"a": "TP"})
