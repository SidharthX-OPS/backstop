"""The doors of Backstop: the few places where the text of a file becomes Python data. These tests read the source."""

import json
from pathlib import Path

import pytest
import yaml

from backstop.readers import load_json, load_yaml

SRC = Path(__file__).parent.parent / "src" / "backstop"
SOURCE = {file.name: file.read_text(encoding="utf-8") for file in sorted(SRC.glob("*.py"))}
FORBIDDEN = ["pickle", "marshal", "eval(", "exec(", "__import__", "getattr(", "subprocess", "os.system", "socket"]


@pytest.mark.parametrize("word", FORBIDDEN)
def test_the_source_has_no_way_to_run_what_a_file_says_and_none_to_open_a_connection(word):
    assert [name for name, text in SOURCE.items() if word in text] == []


def test_there_is_one_door_for_yaml():
    assert [name for name, text in SOURCE.items() if "yaml.load" in text or "from_yaml" in text] == ["readers.py"]
    assert SOURCE["readers.py"].count("yaml.load(") == 1


def test_there_is_one_door_for_json():
    assert [name for name, text in SOURCE.items() if "json.loads(" in text] == ["readers.py"]
    assert SOURCE["readers.py"].count("json.loads(") == 1


def test_every_line_of_an_answer_leaves_through_say():
    assert [name for name, text in SOURCE.items() if "print(" in text] == ["cli.py"]
    printing = [line.split("  #")[0].strip() for line in SOURCE["cli.py"].splitlines() if "print(" in line]
    assert len(printing) == 4 and printing[0] == "print(shown(line))"
    assert all(line.endswith("file=sys.stderr)") for line in printing[1:])


def test_load_yaml_refuses_an_alias():
    with pytest.raises(yaml.YAMLError, match="an alias"):
        load_yaml("first: &name [a, b]\nsecond: *name\n")


def lists(levels):
    return "[" * levels + "]" * levels


def objects(levels):
    return '{"a": ' * levels + "1" + "}" * levels


# Python itself has no fixed limit: version 3.14 follows as deep as the memory of the computer allows
@pytest.mark.parametrize("load", [load_yaml, load_json])
@pytest.mark.parametrize("nested", [lists, objects])
def test_fifty_levels_are_read_and_one_more_is_refused(load, nested):
    assert load(nested(50)) == json.loads(nested(50))
    for levels in (51, 200_000):
        with pytest.raises((yaml.YAMLError, ValueError), match="nested more than 50 levels deep"):
            load(nested(levels))


@pytest.mark.parametrize("load", [load_yaml, load_json])
@pytest.mark.parametrize(
    "text",
    ["[" + ", ".join([lists(49)] * 60) + "]", '["' + "[" * 60 + '"]', r'["\\", "\"' + "[" * 60 + r'\\", "{"]'],
    ids=["many side by side", "in a text", "in a text, behind a quote"],
)
def test_only_what_stands_inside_each_other_counts(load, text):
    assert load(text) == json.loads(text)


@pytest.mark.parametrize("before", [r'"\\"', r'"\\\""', r'"]]]"', r'"\"]"'])
def test_no_text_hides_the_depth_behind_it(before):
    with pytest.raises(ValueError, match="nested more than 50 levels deep"):
        load_json(f"[{before}, {lists(50)}]")


def test_the_json_module_never_gets_a_text_that_is_too_deep(monkeypatch):
    monkeypatch.setattr(json, "loads", lambda *_, **__: pytest.fail("it got the text"))
    with pytest.raises(ValueError, match="nested more than 50 levels deep"):
        load_json(lists(51))


def test_load_json_reads_data():
    assert load_json('{"a": 1, "b": ["x", 1.5, null]}') == {"a": 1, "b": ["x", 1.5, None]}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('{"Image": "whoami.exe", "Image": "calc.exe"}', "the key 'Image' is written twice"),
        ('{"a": {"c": 2, "b": 1, "b": 3}}', "the key 'b' is written twice"),
        ('{"n": ' + "9" * 5000 + "}", "4300"),
        ("{", "Expecting"),
    ],
    ids=["a key twice", "a key twice, further in", "a number of 5,000 digits", "not JSON"],
)
def test_load_json_fails_in_one_way(text, message):
    with pytest.raises(ValueError, match=message):
        load_json(text)
