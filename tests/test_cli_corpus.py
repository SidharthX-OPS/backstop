"""The commands `backstop corpus` and `backstop seed`, and `count --show`: what they print, and with which exit code."""

import json
import re

import pytest

from backstop.cli import main
from backstop.manifest import load_outcomes, save_outcomes
from backstop.readers import read_events

MANIFEST = """\
version: 1
cases:
  - {id: typed, rule: whoami.yml, log: typed.jsonl, expect: fire, note: whoami starts}
  - {id: renamed, rule: whoami.yml, log: renamed.jsonl, expect: missed, note: a copy under another name starts}
  - {id: quiet, rule: whoami.yml, log: quiet.jsonl, expect: silent, note: another program starts}
"""


@pytest.fixture
def small(tmp_path, rule_file):
    """A corpus of three cases on disk. Hands back the path of its manifest."""
    for name, line in {"typed": "whoami /all", "renamed": "wentworth /all", "quiet": "explorer"}.items():
        (tmp_path / f"{name}.jsonl").write_text(json.dumps({"CommandLine": line}) + "\n", encoding="utf-8")
    manifest = tmp_path / "manifest.yml"
    manifest.write_text(MANIFEST, encoding="utf-8")
    return manifest


def corpus(manifest, *words):
    return main(["corpus", str(manifest), *[str(word) for word in words]])


def edit(file, old, new):
    text = file.read_text(encoding="utf-8")
    assert text.count(old) == 1
    file.write_text(text.replace(old, new), encoding="utf-8")


def break_rule(manifest):
    """The rule looks for another word, and catches nothing any more."""
    edit(manifest.parent / "whoami.yml", "'whoami'", "'who am i'")


# ---- the labels ----------------------------------------------------------------------------------------------------
def test_a_corpus_that_is_as_labelled_is_0(small, capsys):
    assert corpus(small) == 0
    assert capsys.readouterr().out == (
        "rule: whoami.yml, 3 cases, TP 1, FN 1, FP 0, TN 1, precision 1.00, recall 0.50\n"
        "AS LABELLED: 3 of 3 cases did what their labels say\n"
    )


def test_every_case_that_is_not_as_labelled_is_named(small, capsys):
    edit(small, "expect: missed", "expect: fire")
    edit(small, "expect: fire, note: whoami", "expect: silent, note: whoami")
    assert corpus(small) == 1
    assert capsys.readouterr().out == (
        "rule: whoami.yml, 3 cases, TP 0, FN 1, FP 1, TN 1, precision 0.00, recall 0.00\n"
        "FP: typed should stay silent, and fired\n"
        "FN: renamed should fire, and did not\n"
        "NOT AS LABELLED: 2 of 3 cases did not do what their labels say\n"
    )


def test_a_known_miss_that_fires_asks_for_another_label(small, capsys):
    edit(small.parent / "renamed.jsonl", "wentworth", "whoami")
    assert corpus(small) == 1
    wanted = "TP: renamed is labelled missed, and fired. The rule catches it now: change the label to fire"
    assert capsys.readouterr().out.splitlines()[1] == wanted


def test_a_ratio_that_does_not_exist_is_n_a(small, capsys):
    small.write_text("version: 1\ncases:\n" + MANIFEST.splitlines()[-1] + "\n", encoding="utf-8")
    for name in ("typed", "renamed"):
        (small.parent / f"{name}.jsonl").unlink()
    assert corpus(small) == 0
    assert "rule: whoami.yml, 1 case, TP 0, FN 0, FP 0, TN 1, precision n/a, recall n/a\n" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("spoil", "message"),
    [
        (lambda folder: (folder / "manifest.yml").unlink(), "manifest not found"),
        (lambda folder: (folder / "quiet.jsonl").write_text(""), "case quiet: the log holds no event"),
        (lambda folder: (folder / "typed.jsonl").write_text("{"), "case typed: .* is not valid JSON"),
        (lambda folder: (folder / "whoami.yml").write_text("title: x"), "case typed: "),
    ],
    ids=["no manifest", "an empty log", "a broken log", "a broken rule"],
)
def test_a_corpus_without_a_full_answer_is_2_and_prints_no_part_of_one(small, capsys, spoil, message):
    spoil(small.parent)
    assert corpus(small) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err.count("\n") == 1
    assert re.search(message, captured.err)


# ---- the saved outcomes --------------------------------------------------------------------------------------------
@pytest.fixture
def saved(small, capsys):
    """The outcomes of the small corpus, saved: typed TP, renamed FN, quiet TN. Hands back the path of the file."""
    p = small.parent / "outcomes.json"
    assert corpus(small, "--save", p) == 0
    assert capsys.readouterr().out.endswith(f"saved: the outcomes of 3 cases, in {p}\n")
    assert load_outcomes(p) == {"typed": "TP", "renamed": "FN", "quiet": "TN"}
    return p


def changes(capsys):
    """What a run prints below the line about the labels."""
    lines = capsys.readouterr().out.splitlines()
    return lines[next(i for i, line in enumerate(lines) if "AS LABELLED: " in line) + 1 :]


def test_a_run_like_the_saved_one_is_unchanged(small, saved, capsys):
    assert corpus(small, "--against", saved) == 0
    assert changes(capsys) == ["UNCHANGED: every case has its saved outcome"]


def test_a_rule_that_got_worse_is_noticed_although_its_label_was_bent_to_fit(small, saved, capsys):
    break_rule(small)
    edit(small, "expect: fire", "expect: missed")
    assert corpus(small) == 0  # the labels alone do not notice
    capsys.readouterr()
    assert corpus(small, "--against", saved) == 1  # the saved outcomes do
    assert changes(capsys) == [
        "worse: typed was TP, and is FN",
        "WORSE THAN SAVED: 1 worse, 0 relabelled, 0 gone, 0 better, 0 new",
    ]


def test_a_label_that_says_the_opposite_about_its_log_is_a_step_back(small, saved, capsys):
    edit(small, "expect: missed", "expect: silent")  # a known miss is declared harmless. The rule did not change
    assert corpus(small, "--against", saved) == 1
    first, last = changes(capsys)
    assert first == "relabelled: renamed was FN, and is TN. The label now says that the attack is not in the log"
    assert last.startswith("WORSE THAN SAVED: 0 worse, 1 relabelled, 0 gone")


def test_a_label_that_now_says_that_the_attack_is_there_is_told_as_that(small, saved, capsys):
    edit(small, "expect: silent", "expect: missed")
    assert corpus(small, "--against", saved) == 1
    assert "quiet was TN, and is FN. The label now says that the attack is in the log" in changes(capsys)[0]


def test_a_case_that_is_gone_is_a_step_back(small, saved, capsys):
    edit(small, MANIFEST.splitlines()[-1] + "\n", "")
    (small.parent / "quiet.jsonl").unlink()
    assert corpus(small, "--against", saved) == 1
    assert changes(capsys)[0] == "gone: quiet was TN"


@pytest.mark.parametrize("kinds", [("worse", "relabelled"), ("worse", "gone"), ("relabelled", "gone")])
def test_one_step_back_never_makes_up_for_another(small, tmp_path, capsys, kinds):
    past = {"worse": {"renamed": "TP"}, "relabelled": {"quiet": "FN"}, "gone": {"old": "TP"}}
    before = tmp_path / "before.json"
    save_outcomes(before, {"typed": "TP", "renamed": "FN", "quiet": "TN"} | past[kinds[0]] | past[kinds[1]])
    assert corpus(small, "--against", before) == 1
    assert [line.split(":")[0] for line in changes(capsys)] == [*kinds, "WORSE THAN SAVED"]


def test_a_step_forward_never_makes_up_for_a_step_back(small, tmp_path, capsys):
    before = tmp_path / "before.json"
    save_outcomes(before, {"typed": "FN", "renamed": "TP", "quiet": "TN"})
    assert corpus(small, "--against", before) == 1
    assert changes(capsys)[-1] == "WORSE THAN SAVED: 1 worse, 0 relabelled, 0 gone, 1 better, 0 new"


def test_better_and_new_are_no_step_back(small, tmp_path, capsys):
    before = tmp_path / "before.json"
    save_outcomes(before, {"typed": "FN", "renamed": "FN"})
    assert corpus(small, "--against", before) == 0
    assert changes(capsys) == [
        "better: typed was FN, and is TP",
        "new: quiet is TN",
        "CHANGED: 0 worse, 0 relabelled, 0 gone, 1 better, 1 new",
    ]


def test_saved_outcomes_that_cannot_be_read_are_2_and_nothing_is_printed(small, tmp_path, capsys):
    assert corpus(small, "--against", tmp_path / "nope.json") == 2
    captured = capsys.readouterr()
    assert captured.out == "" and "file of saved outcomes not found" in captured.err


@pytest.mark.parametrize("option", ["--against", "--save"])
def test_an_empty_name_does_not_switch_the_check_off(small, capsys, option):
    assert corpus(small, option, "") == 2  # what a script hands over when its variable is empty
    captured = capsys.readouterr()
    assert captured.out == "" and "file of saved outcomes cannot be read" in captured.err


def test_a_run_that_is_not_as_labelled_is_never_saved(small, saved, capsys):
    before = saved.read_bytes()
    break_rule(small)
    assert corpus(small, "--save", saved) == 1
    assert changes(capsys) == [f"not saved: the corpus is not as labelled, and {saved} was not written"]
    assert saved.read_bytes() == before


def test_saving_never_writes_over_a_file_that_is_something_else(small, capsys):
    assert corpus(small, "--save", small) == 2  # the manifest itself
    assert "file of saved outcomes cannot be read" in capsys.readouterr().err
    assert small.read_text(encoding="utf-8") == MANIFEST


def test_a_run_is_compared_or_saved_and_never_both(small, saved, capsys):
    with pytest.raises(SystemExit) as stopped:
        corpus(small, "--against", saved, "--save", saved)
    assert stopped.value.code == 2


# ---- count --show --------------------------------------------------------------------------------------------------
def test_count_shows_which_events_match_and_what_the_rule_saw(small, tmp_path, capsys):
    log = tmp_path / "day.jsonl"
    events = [{"CommandLine": "cmd"}, {"CommandLine": "whoami", "User": "x"}, {"CommandLine": "whoami\n/all"}]
    log.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    assert main(["count", str(tmp_path / "whoami.yml"), str(log), "--show", "--max-alerts", "1"]) == 1
    assert capsys.readouterr().out == (
        "event 2: CommandLine=whoami\n"
        "event 3: CommandLine=whoami\\n/all\n"
        f"OVER BUDGET: rule 'Whoami Execution' matched 2 of 3 events in {log} (budget 1)\n"
    )


def test_count_shows_nothing_of_a_log_that_it_could_not_read_to_the_end(small, tmp_path, capsys):
    log = tmp_path / "day.jsonl"
    log.write_text('{"CommandLine": "whoami"}\nNOPE\n', encoding="utf-8")
    assert main(["count", str(tmp_path / "whoami.yml"), str(log), "--show"]) == 2
    assert capsys.readouterr().out == ""


# ---- seed ----------------------------------------------------------------------------------------------------------
@pytest.fixture
def recording(tmp_path, monkeypatch):
    """A recording of three events, on a PC with two private names."""
    monkeypatch.setenv("COMPUTERNAME", "DEVBOX")
    monkeypatch.setenv("USERNAME", "morgan")
    events = [
        {"EventID": 1, "CommandLine": "whoami", "User": "DEVBOX\\morgan", "Hashes": "SHA1=C2"},
        {"EventID": 1, "CommandLine": "explorer.exe caf\u00e9", "User": "NT AUTHORITY\\SYSTEM"},
        {"EventID": 13, "TargetObject": "HKLM\\Software\\morgan"},
    ]
    p = tmp_path / "recording.jsonl"
    p.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    return p


def test_seed_cuts_events_out_and_prints_what_would_leave_this_pc(recording, tmp_path, capsys):
    case = tmp_path / "case.jsonl"
    assert main(["seed", str(recording), "2", "1", str(case)]) == 0
    assert capsys.readouterr().out == (
        '{"EventID": 1, "CommandLine": "explorer.exe caf\u00e9", "User": "NT AUTHORITY\\\\SYSTEM"}\n'
        '{"EventID": 1, "CommandLine": "whoami", "User": "WORKSTATION\\\\alice"}\n'
        "a name was replaced in event 1: User\n"
        f"SEEDED: 2 events, written to {case}\n"
    )
    assert [event["CommandLine"] for event in read_events(case)] == ["explorer.exe caf\u00e9", "whoami"]
    assert case.read_bytes().count(b"\n") == 2 and b"\r" not in case.read_bytes()


def test_seed_keeps_one_more_field_when_it_is_named(recording, tmp_path, capsys):
    case = tmp_path / "case.jsonl"
    assert main(["seed", str(recording), "3", "2", str(case), "--also", "TargetObject"]) == 0  # only one has it
    assert next(read_events(case)) == {"EventID": 13, "TargetObject": "HKLM\\Software\\alice"}


def test_seed_writes_half_a_letter_in_a_way_that_can_be_read_again(tmp_path):
    line = {"CommandLine": "a\ud800b \u0936"}  # Windows allows this in a command line, and a text file does not
    (tmp_path / "recording.jsonl").write_text(json.dumps(line) + "\n", encoding="utf-8")
    case = tmp_path / "case.jsonl"
    assert main(["seed", str(tmp_path / "recording.jsonl"), "1", str(case)]) == 0
    assert list(read_events(case)) == [line]


@pytest.mark.parametrize(
    ("words", "message"),
    [
        (["4", "case.jsonl"], "there is no event 4"),
        (["1", "case.txt"], "the output must end in .jsonl, not '.txt'"),
        (["1", "no-such-folder/case.jsonl"], "the case cannot be written to"),
        (["1", "recording.jsonl"], "exists already, and a case is never overwritten"),
        (["1", "case.jsonl", "--also", "TargetObjekt"], "none of these events has a field 'TargetObjekt'"),
    ],
    ids=["no such event", "another ending", "no such folder", "a file that exists", "a field that is misspelled"],
)
def test_seed_refuses_and_writes_nothing(recording, tmp_path, monkeypatch, capsys, words, message):
    before = recording.read_bytes()
    monkeypatch.chdir(tmp_path)
    assert main(["seed", str(recording), *words]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and message in captured.err
    assert recording.read_bytes() == before and not (tmp_path / "case.jsonl").exists()
