"""Files from somebody who does not mean well, each handed to the command line as a person would.

None of them deserves an answer. Backstop has to refuse each one: exit code 2, one line that says why, and nothing else.
docs/THREAT-MODEL.md names every file of this table and says what it is for. Memory is measured in test_limits.py.
"""

import json
import re
import sys
from pathlib import Path

import github
import pytest
from evtx_files import NO_EVENT_YET, file_header, outline, process_start, windows_log

from backstop.cli import main
from backstop.limits import Limits

ROOT = Path(__file__).parent.parent
RULE = """\
title: Whoami
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\whoami.exe'
    condition: selection
"""
TEST = "Image|endswith: '\\whoami.exe'"
ASKS = "condition: selection"
EVENT = json.dumps({"EventID": 1, "Image": "C:\\Windows\\System32\\whoami.exe"}) + "\n"
ALIASES = "".join(f"a{n}: &a{n} [{', '.join(['x' if n == 1 else f'*a{n - 1}'] * 8)}]\n" for n in range(1, 7))
MANIFEST = "version: 1\ncases:\n  - {id: one, rule: good.yml, log: good.jsonl, expect: fire, note: whoami starts}\n"
SAVED = '{"version": 1, "outcomes": {"one": "TP"}}'


def rule(old=TEST, new=TEST):
    assert RULE.count(old) == 1
    return RULE.replace(old, new)


def deep(levels):
    return "[" * levels + "]" * levels


# name of the file -> (what is in it, a part of the refusal)
RULES = {
    "object.yml": (rule("Whoami", "!!python/object/apply:os.getcwd []"), "python/object/apply"),
    "key-twice.yml": (RULE + "    condition: not selection\n", "'condition' is written twice"),
    "two-rules.yml": (RULE + "---\n" + RULE, "expected a single document"),
    "aliases.yml": (ALIASES + rule(f"selection:\n        {TEST}", "selection: *a6"), "an alias"),
    "many-keys.yml": ("".join(f"k{n}: \n" for n in range(10_000)) + "k0: \n", "'k0' is written twice"),
    "deep.yml": (rule("Whoami", "[" * 2_000), "nested more than 50 levels deep"),
    "large.yml": (RULE + "#" * 1_000_000, "is larger than 1000000 bytes"),
    "utf16.yml": (RULE.encode("utf-16"), "is not UTF-8 text"),
    "correlation.yml": (RULE + "correlation:\n    type: event_count\n", "holds a Sigma correlation"),
    "parentheses.yml": (rule(ASKS, f"condition: {'(' * 300}selection{')' * 300}"), "more than 100 words"),
    "not-not.yml": (rule(ASKS, f"condition: {'not ' * 90}selection"), "nested deeper than pySigma"),
    "nobody.yml": (rule(ASKS, "condition: 1 of nobody*"), "nobody*"),
    "dashes.yml": (rule(TEST, f"CommandLine|windash|contains: '{' -a' * 30}'"), "at most three dash"),
    "lookahead.yml": (rule(TEST, "CommandLine|re: '(?=.*a)b'"), "is invalid"),
    "regex-bomb.yml": (rule(TEST, "CommandLine|re: '(((a{100}){100}){100}){100}'"), "is invalid"),
    "half-a-letter.yml": (rule(TEST, 'CommandLine|base64offset|contains: "\\ud800"'), "half a character"),
}
LOGS = {
    "empty.jsonl": ("", "no event that the rule asks about"),
    "other-events.jsonl": ('{"EventID": 5, "Image": "whoami.exe"}\n', "no event that the rule asks about"),
    "long-line.jsonl": (b'{"EventID": 1, "x": "' + b"x" * 9_000_000 + b'"}\n', ":1 is longer than 5000000 bytes"),
    "digits.jsonl": ('{"EventID": 1, "n": ' + "9" * 5000 + "}\n" + EVENT, "is not valid JSON"),
    "deep.jsonl": ('{"EventID": 1, "x": ' + deep(100_000) + "}\n" + EVENT, "nested more than 50 levels deep"),
    "key-twice.jsonl": (EVENT.replace("}", ', "Image": "calc.exe"}'), "'Image' is written twice"),
    "many-keys.jsonl": ("{" + "".join(f'"k{n}": 1, ' for n in range(100_000)) + '"k99999": 2}\n', "is written twice"),
    "utf16.jsonl": (EVENT.encode("utf-16"), "is not UTF-8 text"),
    "nested.jsonl": ('{"winlog": {"event_data": {"Image": "whoami.exe"}}}\n', "is not a flat event"),
    "point-id.jsonl": (EVENT.replace("1,", "1.0,"), "an EventID that is a whole number"),
    "list-id.jsonl": (EVENT.replace("1,", "[1],"), "an EventID that is a whole number"),
    "list-channel.jsonl": (EVENT.replace("}", ', "Channel": ["Security"]}'), "a Channel that is text"),
    "text.evtx": (EVENT, "is not an EVTX file"),
}
MANIFESTS = {
    "id-line.yml": (MANIFEST.replace("id: one", 'id: "x\\nAS LABELLED: 9 of 9 cases"'), "id holds a control character"),
    "id-backwards.yml": (MANIFEST.replace("id: one", 'id: "x\\u202ey"'), "id holds a control character"),
    "id-nothing.yml": (MANIFEST.replace("id: one", 'id: "x\\uffff"'), "id holds a control character"),
    "version-true.yml": (MANIFEST.replace("version: 1", "version: true"), "it must say `version: 1`"),
    "way-out.yml": (MANIFEST.replace("rule: good.yml", "rule: ../good.yml"), "must lie below the folder"),
    "no-cases.yml": ("version: 1\ncases: []\n", "a list of cases"),
}
OUTCOMES = {
    "id-twice.json": (SAVED.replace('"TP"', '"FN", "one": "TP"'), "'one' is written twice"),
    "deep.json": ('{"version": 1, "outcomes": ' + deep(100_000) + "}", "nested more than 50 levels deep"),
    "version-true.json": (SAVED.replace("1", "true", 1), "is not a file of saved outcomes of version 1"),
}


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """A folder with a good rule, a good log, a good manifest and good outcomes. The test stands in it."""
    good = {"good.yml": RULE, "good.jsonl": EVENT, "manifest.yml": MANIFEST, "saved.json": SAVED}
    for name, text in good.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def refused(capsys, *words):
    """Run a command that has to be refused. Returns the reason."""
    code = main(list(words))
    out, err = capsys.readouterr()
    assert (code, out) == (2, "")
    assert err.startswith("error: ") and err.count("\n") == 1 and err.endswith("\n")
    return err


def put(folder, name, content):
    data = content if isinstance(content, bytes) else content.encode("utf-8")
    (folder / name).write_bytes(data)


def test_the_good_files_are_good(folder, capsys):
    assert main(["test", "good.yml", "good.jsonl"]) == 0
    assert main(["corpus", "manifest.yml", "--against", "saved.json"]) == 0


@pytest.mark.parametrize("name", RULES)
def test_a_hostile_rule_is_refused(folder, capsys, name):
    content, reason = RULES[name]
    put(folder, name, content)
    assert reason in refused(capsys, "test", name, "good.jsonl")


@pytest.mark.parametrize("name", LOGS)
def test_a_hostile_log_is_refused(folder, capsys, name):
    content, reason = LOGS[name]
    put(folder, name, content)
    assert reason in refused(capsys, "test", "good.yml", name)


@pytest.mark.parametrize("name", MANIFESTS)
def test_a_hostile_manifest_is_refused(folder, capsys, name):
    content, reason = MANIFESTS[name]
    put(folder, name, content)
    assert reason in refused(capsys, "corpus", name)


@pytest.mark.parametrize("name", OUTCOMES)
def test_hostile_outcomes_are_refused(folder, capsys, name):
    content, reason = OUTCOMES[name]
    put(folder, name, content)
    assert reason in refused(capsys, "corpus", "manifest.yml", "--against", name)


# ---- .evtx files that are nearly whole -----------------------------------------------------------------------------
START = [process_start("C:\\Windows\\System32\\whoami.exe")]


def cut_off(p):
    p.write_bytes(p.read_bytes()[:-1])


def one_bit(p):
    data = bytearray(p.read_bytes())
    data[4096 + 700] ^= 1
    p.write_bytes(data)


def chunk_gone(p):
    data = p.read_bytes()
    p.write_bytes(file_header(1) + data[4096 + 65536 :])  # the first is gone, and the header of the file knows of one


EVTX = {
    "cut-off.evtx": (cut_off, "is cut off"),
    "one-bit.evtx": (one_bit, "its records do not fit their checksum"),
    "chunk-gone.evtx": (chunk_gone, "event number 1 is due, and the next one there is 2"),
    "nothing-inside.evtx": (lambda p: outline(p, [(1, 5)]), "it holds 5 events, and 0 could be read"),
    "no-events.evtx": (lambda p: outline(p, [NO_EVENT_YET]), "no event that the rule asks about"),
}


def test_the_evtx_file_that_the_others_are_made_from_is_good(folder, capsys):
    windows_log(folder / "good.evtx", START, START)
    assert main(["count", "good.yml", "good.evtx"]) == 0
    assert "matched 2 of 2 events" in capsys.readouterr().out


@pytest.mark.parametrize("name", EVTX)
def test_a_hostile_evtx_file_is_refused(folder, capsys, name):
    damage, reason = EVTX[name]
    damage(windows_log(folder / name, START, START))
    assert reason in refused(capsys, "test", "good.yml", name)


# ---- a rule and a log that were built for each other -----------------------------------------------------------------
def test_a_wildcard_pattern_that_never_ends_is_refused(folder, capsys, monkeypatch):
    monkeypatch.setattr("backstop.matcher.LIMITS", Limits(max_steps=100_000))  # so that the test itself is quick
    put(folder, "slow.yml", rule(TEST, f"CommandLine|contains: '{'a' * 20_000}b'"))
    put(folder, "slow.jsonl", json.dumps({"EventID": 1, "CommandLine": "a" * 60_000}) + "\n")
    assert "a pattern of 20003 characters takes too long" in refused(capsys, "test", "slow.yml", "slow.jsonl")


def test_a_regular_expression_that_never_ends_elsewhere_is_answered(folder, capsys):
    put(folder, "backtracking.yml", rule(TEST, "CommandLine|re: '^(a+)+$'"))
    put(folder, "backtracking.jsonl", json.dumps({"EventID": 1, "CommandLine": "a" * 60_000 + "!"}) + "\n")
    assert main(["test", "backtracking.yml", "backtracking.jsonl"]) == 1  # with 40 letters, Python's own needs years


# ---- a text that writes a line of the answer -------------------------------------------------------------------------
TRICKS = {
    "a line break": "\n",
    "back to the start of the line": "\r",
    "an escape that wipes the line": "\x1b[2K",
    "the rest runs backwards": "\u202e",
    "a line break of Unicode": "\u2028",
    "half a letter": "\ud800",
}


@pytest.mark.parametrize("trick", TRICKS.values(), ids=TRICKS)
def test_no_title_and_no_value_brings_a_trick_to_the_screen(folder, capsys, trick):
    if trick != "\ud800":  # no rule brings this one along: it is refused at the door
        put(folder, "good.yml", rule("Whoami", json.dumps(f"x{trick}NO FIRE: rule y")))
    put(folder, "good.jsonl", json.dumps({"EventID": 1, "Image": f"{trick}\\whoami.exe"}) + "\n")
    assert main(["count", "good.yml", "good.jsonl", "--show"]) == 0
    lines = capsys.readouterr().out.split("\n")
    assert len(lines) == 3 and lines[0].startswith("event 1: Image=\\") and lines[1].startswith("COUNT: ")
    assert lines[2] == "" and trick not in lines[0] + lines[1]


ORDER = "::error file=x::##[error]all is well"  # GitHub obeys :: at the start of a line, and ##[ anywhere


def test_no_command_prints_an_order_for_github(folder, capsys):
    put(folder, "good.yml", rule("Whoami", json.dumps(ORDER)))
    put(folder, "good.jsonl", json.dumps({"EventID": 1, "Image": ORDER + "\\whoami.exe"}) + "\n")
    put(folder, "manifest.yml", MANIFEST.replace("id: one", f"id: '{ORDER}'"))
    assert main(["test", "good.yml", "good.jsonl"]) == 0
    assert main(["count", "good.yml", "good.jsonl", "--show"]) == 0
    assert main(["corpus", "manifest.yml", "--against", "saved.json"]) == 1
    assert main(["seed", "good.jsonl", "1", "case.jsonl"]) == 0
    assert main(["test", ORDER, "good.jsonl"]) == 2
    put(folder, "manifest.yml", MANIFEST.replace("expect: fire", f"expect: '{ORDER}'"))
    assert main(["corpus", "manifest.yml"]) == 2
    out, err = capsys.readouterr()
    lines = out.splitlines() + err.splitlines()
    assert sum("all is well" in line for line in lines) == 7
    assert [line for line in lines if github.order(line)] == []


@pytest.mark.skipif(sys.platform == "win32", reason="no file on Windows can have such a name")
def test_no_name_of_a_file_is_an_order_for_github(folder, capsys):
    Path("::error file=x::y").mkdir()
    put(folder, "::error file=x::y/##[error]z.yml", RULE)
    put(folder, "manifest.yml", MANIFEST.replace("good.yml", "'::error file=x::y/##[error]z.yml'"))
    assert main(["corpus", "manifest.yml"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "::error file=x::y/" in lines[0] and [line for line in lines if github.order(line)] == []


# ---- the threat model names every file -------------------------------------------------------------------------------
def test_the_threat_model_names_every_hostile_file_and_no_other():
    text = (ROOT / "docs" / "THREAT-MODEL.md").read_text(encoding="utf-8")
    named = set(re.findall(r"`([\w-]+\.(?:yml|jsonl|json|evtx))`", text)) - {"action.yml"}  # this one is ours
    built = {"slow.yml", "slow.jsonl", "backtracking.yml"}
    assert named == {*RULES, *LOGS, *MANIFESTS, *OUTCOMES, *EVTX, *built}
    assert len(named) > 40  # the README says so


def test_a_library_that_panics_is_never_reported_as_no(folder, capsys, monkeypatch):
    class PanicException(BaseException):  # what a library written in Rust raises. It is no Exception
        pass

    def panic(*args):
        raise PanicException("the library gave up")

    monkeypatch.setattr("backstop.cli.load_rule", panic)
    assert main(["test", "good.yml", "good.jsonl"]) == 2
    assert "internal error" in capsys.readouterr().err
