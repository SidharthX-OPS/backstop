"""Loading a rule: a good file becomes a rule, and everything else is refused with one kind of error."""

import pytest
from sigma.collection import SigmaCollection

from backstop.errors import RuleLoadError
from backstop.readers import has_control, load_rule

RULE = """\
title: Whoami Started
logsource:
    category: process_creation
detection:
    selection:
        Image|endswith: '\\whoami.exe'
    condition: selection
"""
NO_DETECTION = "title: No Detection\nlogsource:\n    category: process_creation\n"
NO_LOGSOURCE = "title: No Logsource\ndetection:\n    selection:\n        Image: 'a'\n    condition: selection\n"
CORRELATION = """\
title: Many Failed Logons
correlation:
    type: event_count
    rules: [failed_logon]
    group-by: [TargetUserName]
    timespan: 5m
    condition:
        gte: 10
"""
LISTS = "a: &a [x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a]\n"


def written(tmp_path, text, encoding="utf-8"):
    p = tmp_path / "rule.yml"
    p.write_text(text, encoding=encoding)
    return p


def test_a_good_rule_is_loaded(rule_file):
    assert load_rule(rule_file).title == "Whoami Execution"


def test_a_missing_file_is_refused(tmp_path):
    with pytest.raises(RuleLoadError, match="rule file not found"):
        load_rule(tmp_path / "nope.yml")


def test_a_folder_is_refused(tmp_path):
    with pytest.raises(RuleLoadError, match="rule file cannot be read"):
        load_rule(tmp_path)


def test_a_file_that_is_not_utf8_is_refused(tmp_path):
    with pytest.raises(RuleLoadError, match="is not UTF-8 text"):  # what > writes in Windows PowerShell
        load_rule(written(tmp_path, RULE, encoding="utf-16"))


@pytest.mark.parametrize(
    "text",
    [NO_DETECTION, NO_LOGSOURCE, "", "title: [unclosed", "just some text", "- a list\n", "5\n"],
    ids=["no detection", "no logsource", "empty", "broken YAML", "plain text", "a list", "a number"],
)
def test_a_file_that_is_not_a_rule_is_refused(tmp_path, text):
    with pytest.raises(RuleLoadError):
        load_rule(written(tmp_path, text))


def test_an_empty_file_is_refused_as_what_it_is(tmp_path):
    with pytest.raises(RuleLoadError, match="has no rules"):
        load_rule(written(tmp_path, "# a remark, and nothing else\n"))


def test_a_mistake_in_the_yaml_is_named_by_its_place(tmp_path):
    with pytest.raises(RuleLoadError, match=r"line 3, column 12: .*mapping values are not allowed"):
        load_rule(written(tmp_path, "title: T\nlogsource:\n    a: text: more\n"))


def test_yaml_without_an_end_to_its_nesting_is_refused(tmp_path):
    with pytest.raises(RuleLoadError, match="nested deeper than Python can follow"):
        load_rule(written(tmp_path, "[" * 10_000))


def test_a_correlation_rule_is_refused_by_name(tmp_path):
    with pytest.raises(RuleLoadError, match="holds a Sigma correlation"):
        load_rule(written(tmp_path, CORRELATION))


def test_a_file_that_only_sets_defaults_for_other_rules_is_refused(tmp_path):
    with pytest.raises(RuleLoadError, match="has no rules"):
        load_rule(written(tmp_path, "action: global\ntitle: Shared\n"))


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (RULE + "    condition: not selection\n", "'condition' is written twice"),
        (RULE.replace("    cond", "    selection:\n        Image: x\n    cond"), "'selection' is written twice"),
        (LISTS + RULE.replace("selection:\n        Image|endswith: '\\whoami.exe'", "selection: *b"), "an alias"),
        (RULE + "---\n" + RULE, "expected a single document"),
        (RULE.replace("Whoami Started", "!!python/object/apply:os.getcwd []"), "python/object/apply"),
    ],
    ids=["condition twice", "selection twice", "an alias", "two documents", "a Python object"],
)
def test_yaml_that_is_more_than_plain_data_is_refused(tmp_path, text, message):
    with pytest.raises(RuleLoadError, match="is not valid YAML") as refused:
        load_rule(written(tmp_path, text))
    assert message in str(refused.value)


def test_a_rule_reaches_pysigma_as_data_and_never_as_text(tmp_path, monkeypatch):
    def from_yaml(*args, **kwargs):
        raise AssertionError("pySigma was given the text of a rule")

    monkeypatch.setattr(SigmaCollection, "from_yaml", from_yaml)
    assert load_rule(written(tmp_path, RULE)).title == "Whoami Started"


@pytest.mark.parametrize("char", list("\n\t\x1b\x85\u2028\u2029\u202e\u2066\u2069\ud800"))
def test_a_character_that_changes_how_a_line_looks_is_found_wherever_it_stands(char):
    assert [has_control(text) for text in (char, char + "ab", "a" + char + "b", "ab" + char)] == [True] * 4


@pytest.mark.parametrize("text", ["", "a b", "caf\u00e9", "\u0936\u0941\u0930\u0942", "\u05e9\u05dc\u05d5", "\u4f60"])
def test_ordinary_letters_of_every_script_are_none(text):
    assert has_control(text) is False  # Hebrew runs from right to left by itself, and turns nothing around


@pytest.mark.parametrize(
    "title", ['"one\\nNO FIRE: two"', '"x\\e[2K\\rFIRED"', '"a\\tb"'], ids=["a line break", "an escape", "a tab"]
)
def test_a_title_brings_no_control_character_along(tmp_path, title):
    rule = load_rule(written(tmp_path, RULE.replace("Whoami Started", title)))
    assert not has_control(rule.title)  # pySigma takes them out. The title is printed in the line that gives the answer
