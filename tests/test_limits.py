"""No file decides how much memory Backstop spends on it. Each test hands the tool more than a limit allows."""

import json
import tracemalloc
from dataclasses import FrozenInstanceError

import pytest

from backstop.errors import DataLoadError
from backstop.limits import Limits
from backstop.readers import load_rule, read_events

SMALL = Limits(max_line_bytes=200, max_events=3, max_file_bytes=300)
EVENT = '{"Image": "C:\\\\w\\\\whoami.exe"}\n'


def refusal_and_peak(action):
    """Run something that must end in a refusal. Returns its message, and the most memory Python held on the way."""
    tracemalloc.start()
    try:
        with pytest.raises(DataLoadError) as refused:
            action()
        return str(refused.value), tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def test_the_limits_cannot_be_changed_while_the_tool_runs():
    with pytest.raises(FrozenInstanceError):
        Limits().max_events = 10


def test_a_line_as_long_as_the_limit_is_read(tmp_path):
    p = tmp_path / "e.jsonl"
    line = json.dumps({"CommandLine": "x" * 180})
    p.write_text(line + "\n" + EVENT, encoding="utf-8", newline="\n")
    assert len(line) + 1 == 200  # the line, with the character that ends it
    assert len(list(read_events(p, SMALL))) == 2


def test_a_line_over_the_limit_is_refused_by_its_number(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text(EVENT + json.dumps({"CommandLine": "x" * 181}) + "\n", encoding="utf-8", newline="\n")
    with pytest.raises(DataLoadError, match=":2 is longer than 200 bytes"):
        list(read_events(p, SMALL))


def test_the_limit_counts_bytes_and_not_characters(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text(json.dumps({"CommandLine": "\u00e9" * 100}, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    with pytest.raises(DataLoadError, match=":1 is longer than 200 bytes"):  # 120 characters, and 220 bytes
        list(read_events(p, SMALL))


def test_a_line_without_an_end_is_never_taken_into_memory(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_bytes(b'{"CommandLine": "' + b"x" * 3_000_000 + b'"}')
    message, peak = refusal_and_peak(lambda: list(read_events(p, Limits(max_line_bytes=10_000))))
    assert ":1 is longer than 10000 bytes" in message
    assert peak < 300_000  # three million bytes are in the file, and they never were in memory


def test_a_value_full_of_brackets_is_an_ordinary_value(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text(json.dumps({"CommandLine": "[" * 60 + "{" * 60}) + "\n", encoding="utf-8")
    assert list(read_events(p)) == [{"CommandLine": "[" * 60 + "{" * 60}]


def test_a_log_with_more_events_than_the_limit_is_refused(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text(EVENT * 4, encoding="utf-8")
    events = read_events(p, SMALL)
    assert len([next(events) for _ in range(3)]) == 3  # three events are within the limit
    with pytest.raises(DataLoadError, match="holds more than 3 events"):
        next(events)


def test_a_rule_file_over_the_limit_is_refused_without_being_read(tmp_path):
    rule = tmp_path / "rule.yml"
    rule.write_bytes(b"title: T\n" + b"# a remark\n" * 300_000)
    message, peak = refusal_and_peak(lambda: load_rule(rule, Limits(max_file_bytes=10_000)))
    assert "is larger than 10000 bytes" in message
    assert peak < 300_000
