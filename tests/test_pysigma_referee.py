"""The matcher against pySigma's own matcher, on rules and events that nobody thought of.

The two were written by different people, and share the parser of pySigma and RE2. So this test finds a mistake in the
way from a parsed rule to an answer. It cannot find one that both of them inherit from pySigma's parser.
"""

from hypothesis import assume, given, settings
from hypothesis import strategies as st
from sigma.collection import SigmaCollection
from sigma.matching.compiler import MatchCompiler

from backstop.errors import UnsupportedRuleError
from backstop.matcher import evaluate, normalize, parse_condition, validate_condition
from backstop.regex import POLICY

TEXT_FIELDS = ["Image", "CommandLine", "User"]
NAMES = ["sel_a", "sel_b", "filter"]

rule_text = st.text(alphabet="aAbB\\. -/*?\u00e9\u00c9", max_size=5)  # * and ? are wildcards in a rule
log_text = st.text(alphabet="aAbB\\. -/*?\u00e9\u00c9\n", max_size=9)  # and ordinary characters in a log
regexes = st.sampled_from(["a.b", "^a", "b$", "(a|b)+-", "[^a]", r"\\", r"\s-\w", "a*", "\u00e9"])


def several(values):
    return st.lists(values, min_size=1, max_size=3)


field_tests = st.one_of(
    st.tuples(st.sampled_from(["", "|contains", "|startswith", "|endswith"]), rule_text | several(rule_text)),
    st.tuples(st.sampled_from(["|contains|all", "|endswith|all"]), several(rule_text)),
    st.tuples(st.sampled_from(["|contains|windash", "|contains|all|windash"]), several(rule_text)),
    st.tuples(st.just("|base64offset|contains"), st.text(alphabet="ab", min_size=1, max_size=4)),
    st.tuples(st.sampled_from(["|re", "|re|i", "|re|m", "|re|i|s"]), regexes | several(regexes)),
    st.tuples(st.just(""), st.none() | st.tuples(st.none(), rule_text).map(list)),
)
text_maps = st.dictionaries(st.sampled_from(TEXT_FIELDS), field_tests, min_size=1, max_size=3).map(
    lambda tests: {field + modifiers: value for field, (modifiers, value) in tests.items()}
)
numbers = st.integers(0, 3)
maps = st.one_of(text_maps, st.fixed_dictionaries({"ProcessId": numbers | several(numbers)}))
conditions = st.recursive(
    st.sampled_from([*NAMES, "1 of sel_*", "all of sel_*", "1 of them", "all of them", "any of filter"]),
    lambda inner: st.one_of(
        inner.map(lambda c: f"not {c}"),
        inner.map(lambda c: f"({c})"),
        st.tuples(inner, st.sampled_from(["and", "or"]), inner).map(" ".join),
    ),
    max_leaves=5,
)
events = st.fixed_dictionaries(
    {},
    optional={field: log_text | st.none() for field in TEXT_FIELDS} | {"ProcessId": numbers | st.none()},
)


@settings(max_examples=3000, deadline=None)
@given(
    selections=st.fixed_dictionaries({name: maps | several(maps) for name in NAMES}),
    condition=conditions,
    log=st.lists(events, min_size=1, max_size=6),
)
def test_both_matchers_give_the_same_answer(selections, condition, log):
    raw = {"title": "Random", "logsource": {"category": "test"}, "detection": {**selections, "condition": condition}}
    rule = SigmaCollection.from_dicts([raw], policy=POLICY).rules[0]
    try:
        model, text = normalize(rule)
    except UnsupportedRuleError:  # a backslash in front of a wildcard makes it an ordinary character
        assume(False)
    tree = parse_condition(text)
    validate_condition(tree, model)
    theirs = MatchCompiler(policy=POLICY).compile_rule(rule)
    assert [evaluate(tree, event, model) for event in log] == [theirs(event, None) for event in log]
