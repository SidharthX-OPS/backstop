"""Cutting a case out of a recording: the right events, and no private name in what leaves this PC."""

import platform

import pytest
from hypothesis import given
from hypothesis import strategies as st

from backstop.errors import DataLoadError
from backstop.seed import KEEP, cut, pick, private_names, scrub

NAMES = {"morganlefay": "alice", "DEVBOX": "WORKSTATION", "morgan": "alice"}
IMAGE = "C:\\Windows\\System32\\whoami.exe"
EVENT = {
    "EventID": 1,
    "UtcTime": "2026-10-06 11:02:15.036",
    "Image": IMAGE,
    "CommandLine": "whoami",
    "User": "DEVBOX\\morgan",
    "Hashes": "SHA1=C234",
}


# ---- which events --------------------------------------------------------------------------------------------------
def test_events_are_picked_by_their_number_and_in_the_order_of_the_numbers():
    assert pick([{"n": "one"}, {"n": "two"}, {"n": "three"}], [3, 1]) == [{"n": "three"}, {"n": "one"}]


@pytest.mark.parametrize("number", [0, -1, 3])
def test_a_number_that_is_not_there_is_refused(number):
    with pytest.raises(DataLoadError, match=f"there is no event {number}: the log has 2 events"):
        pick([EVENT, EVENT], [1, number])


def test_an_empty_log_has_no_event_to_pick():
    with pytest.raises(DataLoadError, match="there is no event 1: the log has 0 events"):
        pick([], [1])


def test_the_whole_log_is_read_so_that_a_broken_one_is_refused():
    def events():
        yield EVENT
        raise DataLoadError("e.jsonl:2 is not valid JSON")

    with pytest.raises(DataLoadError, match="is not valid JSON"):
        pick(events(), [1])


# ---- which fields --------------------------------------------------------------------------------------------------
def test_only_the_fields_on_the_list_are_kept():
    kept, changed = cut(EVENT, NAMES)
    assert kept == {"EventID": 1, "Image": IMAGE, "CommandLine": "whoami", "User": "WORKSTATION\\alice"}
    assert set(kept) <= set(KEEP) and changed == ["User"]


def test_a_field_can_be_kept_as_well_and_is_searched_for_names():
    event = {"EventID": 13, "TargetObject": "HKU\\S-1-5-21-11-22-33-1001\\Software\\morgan", "Details": 5}
    kept, changed = cut(event, NAMES, also=["TargetObject", "Details", "EventID"])
    assert kept == {"EventID": 13, "TargetObject": "HKU\\S-1-5-21-0-0-0-1001\\Software\\alice", "Details": 5}
    assert changed == ["TargetObject"]


@pytest.mark.parametrize("value", [["DEVBOX\\morgan"], {"name": "morgan"}])
def test_a_kept_field_that_cannot_be_searched_for_names_is_refused(value):
    with pytest.raises(DataLoadError, match="the field User holds a list or an object"):
        cut(EVENT | {"User": value}, NAMES)
    assert "Hashes" not in cut(EVENT | {"Hashes": value}, NAMES)[0]  # this field is not kept, so nothing can leave


# ---- which names ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("text", "scrubbed"),
    [
        ("DEVBOX\\morgan", "WORKSTATION\\alice"),
        ("devbox\\Morgan", "WORKSTATION\\alice"),  # capital letters do not matter
        ("C:\\Users\\morgan\\a.exe", "C:\\Users\\alice\\a.exe"),
        ("\\\\DEVBOX\\share /user:morgan", "\\\\WORKSTATION\\share /user:alice"),
        ("morgans-notes.txt", "morgans-notes.txt"),  # inside a longer word, a name is left alone
        ("my-morgan", "my-morgan"),
        ("morgan2", "morgan2"),
        (IMAGE, IMAGE),
        ("C:\\Users\\MORGAN~1\\a.exe", "C:\\Users\\alice\\a.exe"),  # the short form that Windows has for a long name
        ("c:\\users\\morgan~2\\a.exe", "c:\\users\\alice\\a.exe"),
        ("C:\\PROGRA~1\\a.exe", "C:\\PROGRA~1\\a.exe"),
        ("S-1-5-21-4228717743-1032521047-1810997296-1104", "S-1-5-21-0-0-0-1104"),
        ("S-1-5-18", "S-1-5-18"),  # the account SYSTEM has the same number on every PC
    ],
)
def test_private_names_are_replaced(text, scrubbed):
    assert scrub(text, NAMES) == scrubbed


def test_a_name_of_eight_letters_has_no_short_form():
    assert scrub("C:\\Users\\SIDHAR~1\\a.exe", {"sidharth": "alice"}) == "C:\\Users\\SIDHAR~1\\a.exe"  # somebody else
    for name in ("morganlef", "Morgan F"):  # nine letters, or a blank: then there is one
        assert scrub("C:\\Users\\MORGAN~1\\a.exe", {name: "alice"}) == "C:\\Users\\alice\\a.exe"


@given(
    before=st.text(alphabet=" \\/:\"'.=", max_size=5),
    after=st.text(alphabet=" \\/:\"'.=", max_size=5),
    name=st.sampled_from(["morgan", "MORGAN", "Morgan", "devbox", "DEVBOX", "MorganLeFay"]),
)
def test_a_private_name_that_stands_alone_never_survives(before, after, name):
    assert name.lower() not in scrub(before + name + after, NAMES).lower()


def test_the_names_come_from_the_pc_itself_and_the_longest_comes_first(monkeypatch):
    monkeypatch.setenv("COMPUTERNAME", "DEVBOX")
    monkeypatch.setenv("USERNAME", "morgan")
    monkeypatch.setenv("USERDOMAIN", "CORP")
    monkeypatch.setenv("USERDNSDOMAIN", "corp.example.com")
    names = private_names()
    assert scrub("CORP\\morgan on devbox.corp.example.com", names) == "DOMAIN\\alice on WORKSTATION.domain.test"
    assert platform.node() in names and "" not in names
    assert list(names) == sorted(names, key=len, reverse=True)


def test_on_a_pc_of_your_own_the_domain_is_the_name_of_the_pc(monkeypatch):
    monkeypatch.setenv("COMPUTERNAME", "DEVBOX")
    monkeypatch.setenv("USERDOMAIN", "DEVBOX")
    assert private_names()["DEVBOX"] == "WORKSTATION"
