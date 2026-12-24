"""Which events does a rule ask about?"""

import pytest
from sigma.rule import SigmaLogSource

from backstop.engine import count_matches, rule_fires
from backstop.errors import DataLoadError
from backstop.logsource import CATEGORIES, SERVICES, belongs

SYSMON = "Microsoft-Windows-Sysmon/Operational"
IMAGE = "C:\\Windows\\System32\\whoami.exe"
STARTED = {"EventID": 1, "Channel": SYSMON, "Image": IMAGE}  # Sysmon: a process started
ENDED = {"EventID": 5, "Channel": SYSMON, "Image": IMAGE}  # Sysmon: a process ended
CREATED = {"EventID": 4688, "Channel": "Security", "Image": IMAGE}  # the Security log: a process started
LOGON = {"EventID": 4624, "Channel": "Security"}
WHOAMI = "selection:\n    Image|endswith: '\\whoami.exe'\ncondition: selection\n"
STARTS = SigmaLogSource(category="process_creation", product="windows")


# ---- one category --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("event", "wanted"),
    [
        (STARTED, True),
        (CREATED, True),
        (ENDED, False),
        (LOGON, False),
        ({"EventID": 1, "Channel": "Application"}, False),  # the number 1 of another log is another event
        ({"EventID": 4688, "Channel": SYSMON}, False),
        ({"EventID": 1}, True),  # a log that kept the number and dropped the channel
        ({"EventID": 5}, False),
        ({"EventID": "1", "Channel": SYSMON}, True),  # the number as text
        ({"EventID": "01"}, True),  # and written in another way
        ({"EventID": 1, "Channel": SYSMON.upper()}, True),
        ({"Image": IMAGE}, True),  # an event that does not say what it is
        ({"EventID": None, "Channel": None}, True),
    ],
)
def test_which_events_are_process_starts(event, wanted):
    assert belongs(STARTS, event) is wanted


def test_a_rule_without_a_product_is_asked_about_the_same_events():
    source = SigmaLogSource(category="process_creation")
    assert [belongs(source, event) for event in (STARTED, CREATED, ENDED, LOGON)] == [True, True, False, False]


# ---- every category and every service ------------------------------------------------------------------------------
@pytest.mark.parametrize("category", CATEGORIES)
def test_a_category_takes_its_own_events_and_no_other(category):
    source = SigmaLogSource(category=category, product="windows")
    every = {kind for kinds in CATEGORIES.values() for kind in kinds}
    taken = {(channel, number) for channel, number in every if belongs(source, {"EventID": number, "Channel": channel})}
    assert taken == CATEGORIES[category]


@pytest.mark.parametrize("service", SERVICES)
def test_a_service_takes_every_event_of_its_own_channels_and_no_other(service):
    source = SigmaLogSource(service=service, product="windows")
    every = {channel for channels in SERVICES.values() for channel in channels}
    assert {channel for channel in every if belongs(source, {"EventID": 7, "Channel": channel})} == SERVICES[service]


def test_a_service_cannot_judge_an_event_without_a_channel():
    assert belongs(SigmaLogSource(service="security", product="windows"), {"EventID": 4624}) is True


def test_a_rule_with_a_category_and_a_service_asks_for_both():
    source = SigmaLogSource(category="process_creation", product="windows", service="security")
    assert [belongs(source, event) for event in (STARTED, CREATED, LOGON)] == [False, True, False]


@pytest.mark.parametrize(
    ("category", "wanted"),
    [("registry_add", ["CreateKey"]), ("registry_delete", ["DeleteKey", "DeleteValue"])],
)
def test_a_key_that_was_made_is_told_apart_from_one_that_was_deleted(category, wanted):
    source = SigmaLogSource(category=category, product="windows")
    event = {"EventID": 12, "Channel": SYSMON}
    kinds = ["CreateKey", "DeleteKey", "DeleteValue"]
    assert [kind for kind in kinds if belongs(source, {**event, "EventType": kind})] == wanted
    for silent in ({}, {"EventType": None}, {"EventType": "INFO"}):  # nobody can tell. NXLog writes INFO over the type
        assert belongs(source, {**event, **silent}) is True
    assert belongs(source, {**event, "EventID": 13, "EventType": wanted[0]}) is False
    assert belongs(SigmaLogSource(category="registry_event"), {**event, "EventType": "DeleteKey"}) is True


# ---- when nobody can tell ------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "source",
    [
        SigmaLogSource(category="process_creation", product="linux"),  # Sysmon for Linux numbers its events as well
        SigmaLogSource(category="file_access", product="windows"),  # not in the lists
        SigmaLogSource(product="windows"),
    ],
    ids=["another product", "a category without a list", "a product alone"],
)
def test_without_a_list_every_event_belongs(source):
    assert belongs(source, ENDED) is True
    assert belongs(source, {"EventID": 1.0}) is True  # and nothing is asked of its number


@pytest.mark.parametrize(
    "event",
    [
        {"EventID": 1.0},  # what some programs make of a number
        {"EventID": True},
        {"EventID": "1.0"},
        {"EventID": " 1"},
        {"EventID": ""},
        {"EventID": [1]},
        {"EventID": 1, "Channel": [SYSMON]},
        {"EventID": 1, "Channel": 5},
    ],
    ids=["a point", "true", "a point, as text", "a blank", "empty", "a list", "channel: a list", "channel: a number"],
)
def test_an_event_that_cannot_say_what_it_is_is_refused_and_not_passed_over(event):
    with pytest.raises(DataLoadError, match="an event says what it is with an EventID"):
        belongs(STARTS, event)


# ---- what that means for an answer ---------------------------------------------------------------------------------
def test_a_rule_for_process_starts_does_not_fire_on_the_end_of_a_process(make_rule):
    other = {"EventID": 1, "Channel": SYSMON, "Image": "C:\\Windows\\explorer.exe"}
    assert rule_fires(make_rule(WHOAMI), [ENDED, other]) is False
    assert rule_fires(make_rule(WHOAMI), [ENDED, STARTED]) is True


def test_a_log_without_an_event_for_the_rule_gets_no_answer(make_rule):
    with pytest.raises(DataLoadError, match="no event that the rule asks about"):
        rule_fires(make_rule(WHOAMI), [ENDED, LOGON])  # two events, and the rule was asked about neither


def test_only_the_events_that_the_rule_asks_about_are_counted(make_rule):
    assert count_matches(make_rule(WHOAMI), [STARTED, ENDED, LOGON, CREATED]) == (2, 2)
    assert count_matches(make_rule(WHOAMI), [ENDED, LOGON]) == (0, 0)
