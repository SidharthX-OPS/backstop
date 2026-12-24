"""Regular expressions: they end, they are quiet, and they take any text that a log can hold."""

import time

import pytest

from backstop.engine import rule_fires
from backstop.errors import RuleLoadError
from backstop.readers import load_rule
from backstop.regex import found_in

RULE = """\
title: A Regular Expression
logsource:
    category: process_creation
detection:
    selection:
        CommandLine|re: '{}'
    condition: selection
"""


def written(tmp_path, pattern):
    p = tmp_path / "rule.yml"
    p.write_text(RULE.format(pattern), encoding="utf-8")
    return p


def test_a_pattern_that_would_keep_pythons_own_engine_busy_for_years_is_answered_at_once(make_rule):
    rule = make_rule("selection:\n    CommandLine|re: '(a+)+$'\ncondition: selection\n")
    started = time.perf_counter()
    assert rule_fires(rule, [{"CommandLine": "a" * 100_000 + "!"}]) is False
    assert time.perf_counter() - started < 5  # it takes a few thousandths of a second. re would need 2 ** 100,000 steps


@pytest.mark.parametrize("pattern", [r"(?=x)a", r"(a)\1", "("], ids=["lookahead", "backreference", "never closed"])
def test_a_pattern_that_re2_does_not_know_is_refused_when_the_rule_is_loaded(tmp_path, pattern):
    with pytest.raises(RuleLoadError, match="Regular expression"):
        load_rule(written(tmp_path, pattern))


def test_a_refused_pattern_writes_nothing_past_the_tool(tmp_path, capfd):
    """RE2 is C++, and can write to stderr without Python knowing. It would repeat the pattern as it is."""
    with pytest.raises(RuleLoadError):
        load_rule(written(tmp_path, "(::error::forged"))
    assert capfd.readouterr() == ("", "")


@pytest.mark.parametrize(
    ("pattern", "text", "found"),
    [
        ("a.b", "xa\ud800b", True),  # half a character: Windows allows it, and JSON can carry it as \ud800
        ("^whoami$", "whoami\udc00", False),
        ("who(ami)?", "WHOAMI", False),  # capital letters count...
        ("(?i)who(ami)?", "WHOAMI", True),  # ...unless the rule says |re|i
        ("a$", "a\n", False),  # $ is the end of the text, and not the end of a line
    ],
)
def test_found_in(pattern, text, found):
    assert found_in(pattern, text) is found
