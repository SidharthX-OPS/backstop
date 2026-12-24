"""The judge: a label and what the rule did become an outcome, outcomes become numbers, and two runs become a list."""

import os

import pytest
from hypothesis import given
from hypothesis import strategies as st

from backstop.corpus import as_labelled, check_questions, classify, diff_runs, measure, run_case, run_corpus
from backstop.errors import DataLoadError, RuleLoadError
from backstop.manifest import LABELS, OUTCOMES, Case


@pytest.mark.parametrize(
    ("expect", "fired", "outcome", "fits"),
    [
        ("fire", True, "TP", True),
        ("fire", False, "FN", False),
        ("silent", True, "FP", False),
        ("silent", False, "TN", True),
        ("missed", True, "TP", False),  # the rule catches it after all, so it is no known miss any more
        ("missed", False, "FN", True),
    ],
)
def test_a_label_and_what_the_rule_did_become_an_outcome(expect, fired, outcome, fits):
    assert classify(expect, fired) == outcome
    assert as_labelled(expect, outcome) is fits


@pytest.fixture
def make_case(tmp_path, rule_file):
    """Hand a test a function that puts one case on disk: make_case("a", "fire", "whoami /all")."""

    def make(case_id, expect, command_line):
        log = tmp_path / f"{case_id}.jsonl"
        log.write_text(f'{{"CommandLine": "{command_line}"}}\n', encoding="utf-8")
        return Case(id=case_id, rule=rule_file, log=log, expect=expect, note="a test")

    return make


def test_a_corpus_is_run_case_by_case(make_case):
    cases = [
        make_case("a", "fire", "whoami"),
        make_case("b", "fire", "cmd"),
        make_case("c", "silent", "whoami"),
        make_case("d", "silent", "cmd"),
        make_case("e", "missed", "cmd"),
    ]
    assert run_corpus(cases) == {"a": "TP", "b": "FN", "c": "FP", "d": "TN", "e": "FN"}


def test_a_case_without_an_answer_is_an_error_that_names_the_case(make_case):
    empty, broken = make_case("empty", "silent", "cmd"), make_case("broken", "fire", "whoami")
    empty.log.write_text("", encoding="utf-8")
    with pytest.raises(DataLoadError, match="case empty: the log holds no event that the rule asks about"):
        run_case(empty)  # a rule that was asked about nothing did not stay silent
    broken.rule.write_text("title: x\n", encoding="utf-8")
    with pytest.raises(RuleLoadError, match="case broken: "):
        run_corpus([broken])


def test_outcomes_become_numbers():
    assert measure(["TP", "TP", "TP", "FN", "FP", "TN"]) == {
        "counts": {"TP": 3, "FN": 1, "FP": 1, "TN": 1},
        "precision": 0.75,
        "recall": 0.75,
    }
    assert measure(["TP", "FN", "FN", "FN"])["recall"] == 0.25 and measure(["TP", "FN"])["precision"] == 1.0
    assert measure(["TP", "FP", "FP", "FP"])["precision"] == 0.25 and measure(["TP", "FP"])["recall"] == 1.0


def test_a_ratio_with_nothing_below_the_line_is_none():
    assert measure(["TN", "TN"]) == {"counts": {"TP": 0, "FN": 0, "FP": 0, "TN": 2}, "precision": None, "recall": None}
    assert measure(["FN"])["precision"] is None and measure(["FN"])["recall"] == 0.0
    assert measure(["FP"])["precision"] == 0.0 and measure(["FP"])["recall"] is None


# ---- what changed between two runs ---------------------------------------------------------------------------------
NOTHING = {"worse": [], "relabelled": [], "gone": [], "better": [], "new": []}


@pytest.mark.parametrize(
    ("before", "now", "kind"),
    [
        ("TP", "FN", "worse"),  # the rule lost an attack
        ("TN", "FP", "worse"),  # the rule began to give a false alarm
        ("FN", "TP", "better"),
        ("FP", "TN", "better"),
        ("FN", "TN", "relabelled"),  # a miss that is declared harmless. The rule is as silent as it was before
        ("FP", "TP", "relabelled"),  # a false alarm that is declared an attack
        ("TP", "FP", "relabelled"),
        ("TP", "TN", "relabelled"),
        ("FN", "FP", "relabelled"),
        ("TN", "FN", "relabelled"),
        ("TN", "TP", "relabelled"),
        ("FP", "FN", "relabelled"),
    ],
)
def test_every_way_in_which_an_outcome_can_change(before, now, kind):
    assert diff_runs({"case": before}, {"case": now}) == NOTHING | {kind: [("case", before, now)]}


def test_a_new_case_is_no_step_back_and_a_case_that_is_gone_is_no_step_forward():
    assert diff_runs({}, {"a": "FN"}) == NOTHING | {"new": [("a", "", "FN")]}
    assert diff_runs({"a": "FP"}, {}) == NOTHING | {"gone": [("a", "FP", "")]}


def test_two_equal_runs_have_no_changes():
    assert diff_runs({"a": "TP", "b": "FN"}, {"b": "FN", "a": "TP"}) == NOTHING


RUN = st.dictionaries(st.sampled_from("abcdef"), st.sampled_from(OUTCOMES))


@given(before=RUN, now=RUN)
def test_every_case_that_changed_is_in_one_list_and_no_other_is(before, now):
    listed = [case_id for changed in diff_runs(before, now).values() for case_id, _, _ in changed]
    assert len(listed) == len(set(listed))
    assert set(listed) == {case_id for case_id in before.keys() | now.keys() if before.get(case_id) != now.get(case_id)}


@pytest.mark.parametrize("fired", [True, False])
@pytest.mark.parametrize("new", LABELS)
@pytest.mark.parametrize("old", LABELS)
def test_a_label_alone_never_makes_a_rule_better(old, new, fired):
    """The rule does what it did before, and somebody changes the label. That is no improvement."""
    assert diff_runs({"case": classify(old, fired)}, {"case": classify(new, fired)})["better"] == []


# ---- does a case still ask what it asked before? -------------------------------------------------------------------
RULE = "title: T\n{}logsource: {{category: test}}\ndetection: {{s: {{Image: a.exe}}, condition: s}}\n"
NUMBER = "id: 0ef56343-059e-4cb6-adc1-4c3c967c5e4{}\n"


@pytest.fixture
def ask(tmp_path):
    """Compare two corpora of one case each: the name of its rule, the text of the rule, and the text of its log."""

    def compare(before, now, gone=False):
        corpora = []
        for folder, (name, rule, log) in (("then", before), ("now", now)):
            (tmp_path / folder).mkdir()
            (tmp_path / folder / name).write_text(rule, encoding="utf-8")
            (tmp_path / folder / "log.jsonl").write_text(log, encoding="utf-8")
            os.utime(tmp_path / folder / "log.jsonl", (1, 1))  # the same time, so that nothing but the content can tell
            corpora.append([Case("one", tmp_path / folder / name, tmp_path / folder / "log.jsonl", "fire", "-")])
        found = check_questions(corpora[0], tmp_path / "then", [] if gone else corpora[1], tmp_path / "now")
        return [(one.kind, one.case_id, one.text, one.is_bad) for one in found.findings], found.verdict

    return compare


LOG = ("exchanged", "one", "has another log than before", True)
OTHER_RULE = ("exchanged", "one", "asks another rule than before", True)
SAME = ([], "SAME QUESTIONS: every case still asks the same rule about the same log")


def test_a_rule_that_changed_is_still_the_same_question(ask):
    assert ask(("a.yml", RULE.format(""), "{}"), ("a.yml", RULE.format(NUMBER.format(1)), "{}")) == SAME


def test_a_log_that_changed_is_another_question(ask):
    found, verdict = ask(("a.yml", RULE.format(""), '{"a": 1}'), ("a.yml", RULE.format(""), '{"a": 2}'))
    assert found == [LOG]
    assert verdict == "OTHER QUESTIONS: 1 of 1 cases no longer ask the same rule about the same log"


@pytest.mark.parametrize(
    ("old", "new", "same"),
    [(NUMBER.format(1), NUMBER.format(1), True), (NUMBER.format(1), NUMBER.format(2), False), ("", "", False)],
    ids=["the same id", "another id", "no id"],
)
def test_a_rule_under_another_name_is_the_same_rule_only_if_its_id_says_so(ask, old, new, same):
    found, _ = ask(("a.yml", RULE.format(old), "{}"), ("b.yml", RULE.format(new), "{}"))
    assert found == ([] if same else [OTHER_RULE])


def test_a_case_with_another_rule_and_another_log_is_one_case(ask):
    found, verdict = ask(("a.yml", RULE.format(""), "{}"), ("b.yml", RULE.format(""), "{ }"))
    assert len(found) == 2 and "1 of 1 cases" in verdict


def test_a_case_that_is_gone_asks_nothing(ask):
    assert ask(("a.yml", RULE.format(""), "1"), ("a.yml", RULE.format(""), "2"), gone=True) == SAME

