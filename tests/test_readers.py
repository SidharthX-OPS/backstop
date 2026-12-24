"""Reading a log: every event of it is handed over, or the log is refused."""

import pytest

from backstop.errors import DataLoadError
from backstop.readers import read_events

WINLOGBEAT = '{"@timestamp": "2026-10-06", "winlog": {"event_id": "1", "event_data": {"Image": "whoami.exe"}}}'


def written(tmp_path, content, name="e.jsonl"):
    p = tmp_path / name
    p.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    return p


# ---- .jsonl --------------------------------------------------------------------------------------------------------
def test_every_line_becomes_an_event(tmp_path):
    assert list(read_events(written(tmp_path, '{"a": 1}\n{"a": 2}\n'))) == [{"a": 1}, {"a": 2}]


def test_blank_lines_are_passed_over(tmp_path):
    assert list(read_events(written(tmp_path, '\n{"a": 1}\n\n{"a": 2}\n'))) == [{"a": 1}, {"a": 2}]


def test_a_byte_order_mark_is_accepted(tmp_path):
    assert list(read_events(written(tmp_path, b'\xef\xbb\xbf{"a": 1}\n{"a": 2}\n'))) == [{"a": 1}, {"a": 2}]


def test_a_missing_log_is_refused(tmp_path):
    with pytest.raises(DataLoadError, match="log not found"):
        list(read_events(tmp_path / "nope.jsonl"))


def test_a_folder_is_refused(tmp_path):
    (tmp_path / "folder.jsonl").mkdir()
    with pytest.raises(DataLoadError, match="log cannot be read"):
        list(read_events(tmp_path / "folder.jsonl"))


def test_a_line_that_is_not_json_is_refused_by_its_number(tmp_path):
    with pytest.raises(DataLoadError, match=":2 is not valid JSON"):
        list(read_events(written(tmp_path, '{"a": 1}\nNOPE\n')))


@pytest.mark.parametrize("line", ["5", '"just text"', "[1, 2]", "null"])
def test_a_line_that_is_not_an_object_is_refused(tmp_path, line):
    with pytest.raises(DataLoadError, match=":2 is not a JSON object"):
        list(read_events(written(tmp_path, '{"a": 1}\n' + line + "\n")))


def test_the_line_that_is_not_utf8_is_named(tmp_path):
    with pytest.raises(DataLoadError, match=":3 is not UTF-8 text"):
        list(read_events(written(tmp_path, b'{"a": 1}\n{"a": 2}\n{"Product": "Microsoft\xae Windows"}\n')))


def test_a_log_in_utf16_is_refused(tmp_path):
    with pytest.raises(DataLoadError, match=":1 is not UTF-8 text"):
        list(read_events(written(tmp_path, '{"a": 1}\n'.encode("utf-16"))))


@pytest.mark.parametrize(
    ("line", "message"),
    [
        ('{"Image": "whoami.exe", "Image": "calc.exe"}', "the key 'Image' is written twice"),
        ('{"EventID": ' + "9" * 5000 + "}", "4300"),
        ('{"a": ' + "[" * 100_000 + "]" * 100_000 + "}", "nested deeper than Python can follow"),
    ],
    ids=["a key twice", "a number of 5,000 digits", "100,000 levels"],
)
def test_a_line_that_the_json_module_would_misread_or_die_of_is_refused(tmp_path, line, message):
    with pytest.raises(DataLoadError, match=":2 is not valid JSON") as refused:
        list(read_events(written(tmp_path, '{"a": 1}\n' + line + "\n")))
    assert message in str(refused.value)


def test_a_line_in_another_nesting_is_refused_and_not_passed_over_in_silence(tmp_path):
    with pytest.raises(DataLoadError, match=":2 is not a flat event: the field 'winlog' holds an object"):
        list(read_events(written(tmp_path, '{"Image": "a.exe"}\n' + WINLOGBEAT + "\n")))


def test_a_line_that_is_nested_like_a_windows_event_becomes_flat(tmp_path):
    line = '{"Event": {"System": {"EventID": 1, "Channel": "c"}, "EventData": {"Image": "a.exe"}}}\n'
    wanted = {"EventID": 1, "Channel": "c", "Provider_Name": None, "Image": "a.exe"}
    assert list(read_events(written(tmp_path, line))) == [wanted]


def test_a_process_start_of_the_security_log_gets_the_names_of_sysmon_whoever_made_it_flat(tmp_path):
    line = '{"EventID": 4688, "Channel": "security", "NewProcessName": "a.exe", "ParentProcessName": "b.exe"}\n'
    [event] = read_events(written(tmp_path, line))
    assert (event["Image"], event["ParentImage"]) == ("a.exe", "b.exe")


@pytest.mark.parametrize("line", ['{"Event": {"Image": "a.exe"}}', '{"Event": {"System": {}, "EventData": {"a": {}}}}'])
def test_a_line_that_only_looks_like_a_windows_event_is_refused(tmp_path, line):
    with pytest.raises(DataLoadError, match=":1 is not a flat event"):
        list(read_events(written(tmp_path, line + "\n")))


def test_a_flat_event_may_hold_a_list(tmp_path):
    assert list(read_events(written(tmp_path, '{"Hashes": ["SHA1=C2", "MD5=77"]}\n'))) == [
        {"Hashes": ["SHA1=C2", "MD5=77"]}
    ]


# ---- which reader? -------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["log.txt", "log.json", "log"])
def test_an_ending_without_a_reader_is_refused(tmp_path, name):
    with pytest.raises(DataLoadError, match="no reader for the ending"):
        list(read_events(written(tmp_path, '{"a": 1}\n', name)))


def test_the_ending_may_be_written_in_capitals(tmp_path):
    assert list(read_events(written(tmp_path, '{"a": 1}\n', "LOG.JSONL"))) == [{"a": 1}]


# ---- a generator reads when it is asked, and not before --------------------------------------------------------------
def test_nothing_is_read_and_nothing_fails_until_the_first_event_is_asked_for(tmp_path):
    events = read_events(tmp_path / "nope.jsonl")  # no error here, although the file does not exist
    with pytest.raises(DataLoadError, match="log not found"):
        next(events)


def test_the_events_before_a_broken_line_were_handed_over_already(tmp_path):
    events = read_events(written(tmp_path, '{"a": 1}\nNOPE\n'))
    assert next(events) == {"a": 1}
    with pytest.raises(DataLoadError):
        next(events)
