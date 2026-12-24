"""The doors of Backstop: the few places where the text of a file becomes Python data. These tests read the source."""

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
    printing = [line.strip() for line in SOURCE["cli.py"].splitlines() if "print(" in line]
    assert len(printing) == 3 and printing[0] == "print(shown(line))"
    assert all(line.endswith("file=sys.stderr)") for line in printing[1:])


def test_load_yaml_refuses_an_alias():
    with pytest.raises(yaml.YAMLError, match="an alias"):
        load_yaml("first: &name [a, b]\nsecond: *name\n")


def test_load_yaml_names_text_that_is_nested_too_deep():
    with pytest.raises(yaml.YAMLError, match="nested deeper than Python can follow"):
        load_yaml("[" * 10_000)


def test_load_json_reads_data():
    assert load_json('{"a": 1, "b": ["x", 1.5, null]}') == {"a": 1, "b": ["x", 1.5, None]}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('{"Image": "whoami.exe", "Image": "calc.exe"}', "the key 'Image' is written twice"),
        ('{"a": {"b": 1, "c": 2, "b": 3}}', "the key 'b' is written twice"),
        ('{"n": ' + "9" * 5000 + "}", "4300"),
        ("[" * 100_000 + "]" * 100_000, "nested deeper than Python can follow"),
        ("{", "Expecting"),
    ],
    ids=["a key twice", "a key twice, further in", "a number of 5,000 digits", "100,000 levels", "not JSON"],
)
def test_load_json_fails_in_one_way(text, message):
    with pytest.raises(ValueError, match=message):
        load_json(text)
