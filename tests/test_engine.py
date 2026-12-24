"""The engine: one rule, a stream of events, one answer."""

import pytest

from backstop.engine import count_matches, rule_fires
from backstop.errors import DataLoadError, RuleLoadError, UnsupportedRuleError

WHOAMI = r"""
    selection_img:
        Image|endswith: '\whoami.exe'
    selection_cli:
        CommandLine|contains: 'whoami'
    filter:
        User: 'SYSTEM'
    condition: (selection_img or selection_cli) and not filter
"""
ATTACK = {"Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /all", "User": "alice"}
QUIET = {"Image": "C:\\Windows\\explorer.exe", "CommandLine": "explorer.exe", "User": "alice"}
FILTERED = {"Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami", "User": "SYSTEM"}


def test_fires_when_one_event_satisfies_the_rule(make_rule):
    assert rule_fires(make_rule(WHOAMI), [QUIET, ATTACK, QUIET]) is True


def test_silent_when_no_event_satisfies_the_rule(make_rule):
    assert rule_fires(make_rule(WHOAMI), [QUIET, FILTERED]) is False


def test_an_empty_log_gets_no_answer(make_rule):
    with pytest.raises(DataLoadError, match="no event that the rule asks about"):
        rule_fires(make_rule(WHOAMI), [])


def test_one_event_must_satisfy_the_whole_condition(make_rule):
    rule = make_rule(r"""
        selection_img:
            Image|endswith: '\net.exe'
        selection_cli:
            CommandLine|contains: 'user /add'
        condition: selection_img and selection_cli
    """)
    half_one = {"Image": "C:\\Windows\\System32\\net.exe", "CommandLine": "net view"}
    half_two = {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "echo user /add"}
    assert rule_fires(rule, [half_one, half_two]) is False


def test_stops_at_the_first_event_that_satisfies_the_rule(make_rule):
    def stream():
        yield QUIET
        yield ATTACK
        raise AssertionError("the engine asked for an event after the answer was known")
    assert rule_fires(make_rule(WHOAMI), stream()) is True


def never():
    """A stream that must not be read at all."""
    raise AssertionError("the engine read an event of a rule it should have refused")
    yield {}          # never reached. It is here to make this function a generator.


@pytest.mark.parametrize("condition", ["1 of typo", "all of nothing_*"])
def test_broken_rule_is_refused_before_any_event_is_read(make_rule, condition):
    rule = make_rule(f"selection:\n    Image: 'a'\ncondition: {condition}\n")
    with pytest.raises(RuleLoadError):
        rule_fires(rule, never())


def test_unsupported_rule_is_refused_before_any_event_is_read(make_rule):
    rule = make_rule("selection:\n    Image|cased: 'A'\ncondition: selection\n")
    with pytest.raises(UnsupportedRuleError):
        rule_fires(rule, never())


def test_count_matches_counts_every_event(make_rule):
    assert count_matches(make_rule(WHOAMI), [QUIET, ATTACK, FILTERED, ATTACK]) == (2, 4)


def test_count_matches_of_an_empty_log(make_rule):
    assert count_matches(make_rule(WHOAMI), []) == (0, 0)


def test_count_matches_reads_a_stream_to_its_end(make_rule):
    stream = (event for event in [ATTACK, QUIET, ATTACK])
    assert count_matches(make_rule(WHOAMI), stream) == (2, 3)
    assert list(stream) == []                     # the stream is used up


@pytest.mark.parametrize("value, fires", [
    (4688, True),                # a number in the event
    ("4688", True),              # the same digits, as text
    (4688.0, False),             # KNOWN LIMIT: as text this value is "4688.0"
    ("04688", False),            # text is compared as text: no zero is ignored
])
def test_a_number_in_an_event_is_compared_as_text(make_rule, value, fires):
    rule = make_rule("selection:\n    ProcessId: 4688\ncondition: selection\n")
    assert rule_fires(rule, [{"ProcessId": value}]) is fires


@pytest.mark.parametrize("value, fires", [
    (True, True),                # as text: "True". Case is ignored.
    ("TRUE", True),
    (False, False),
    (1, False),                  # as text: "1"
])
def test_true_and_false_in_an_event_are_compared_as_text(make_rule, value, fires):
    rule = make_rule("selection:\n    Elevated: 'true'\ncondition: selection\n")
    assert rule_fires(rule, [{"Elevated": value}]) is fires
