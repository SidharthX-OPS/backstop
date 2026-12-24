"""The matcher, piece by piece: one value, one selection, the way from pySigma, the condition, the answer."""

import itertools

import pytest
from sigma.types import (
    SigmaCasedString,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
)

from backstop.errors import DataLoadError, RuleLoadError, UnsupportedRuleError
from backstop.matcher import (
    Parser,
    evaluate,
    glob_for,
    lex,
    normalize,
    parse_condition,
    patterns_for,
    resolve,
    selection_matches,
    validate_condition,
    value_matches,
    wildcard_match,
)


@pytest.mark.parametrize("pattern, text, expected", [
    ("abc", "abc", True),
    ("abc", "ABC", True),              # case is ignored
    ("a?c", "abc", True),              # ? stands for exactly one character
    ("a?c", "ac", False),              # ...and "exactly one" means not zero
    ("abc", "abcd", False),            # text is longer than the pattern
    ("abcd", "abc", False),            # pattern is longer than the text
    ("", "", True),
    ("?", "", False),
])
def test_wildcard_without_star(pattern, text, expected):
    assert wildcard_match(pattern, text) is expected


@pytest.mark.parametrize("pattern, text, expected", [
    ("*", "", True),                           # a star may stand for nothing
    ("*", "anything", True),
    ("a*", "a", True),
    ("a*c", "abbbc", True),
    ("a*c", "abbb", False),
    ("*ab", "aab", True),                      # needs a second try at the star
    ("*whoami*", "run WHOAMI now", True),
    ("*\\whoami.exe", "c:\\x\\whoami.exe", True),
    ("*\\whoami.exe", "c:\\x\\whoami.exe.txt", False),
    ("a*b*c", "a-b-b-c", True),
    ("a**c", "ac", True),                      # two stars in a row
    ("aa*ab", "aab", False),                   # the star may not reuse text that is already taken
    ("*?", "", False),                         # the ? still needs one character
    ("a*", "a*b", True),                       # a star in the TEXT is an ordinary character
    ("*\\temp\\*", "del C:\\Temp\\*.log", True),
])
def test_wildcard_with_star(pattern, text, expected):
    assert wildcard_match(pattern, text) is expected


@pytest.mark.parametrize("kind, pattern, value, expected", [
    ("glob", "*whoami*", "cmd /c WHOAMI", True),         # glob: case is ignored
    ("glob", "4688", 4688, True),                        # a number in the event is compared as text
    ("glob", "4688", 4689, False),
    ("regex", "who.mi", "run whoami", True),             # regex: found anywhere in the text
    ("regex", "whoami$", "whoami.exe", False),
    ("regex", "user /ADD", "net user /add", False),      # regex: case matters
    ("regex", "(?i)user /ADD", "net user /add", True),   # ...unless the rule says |re|i
    ("null", "", "", False),                             # an empty text is a value, and null is none
])
def test_value_matches(kind, pattern, value, expected):
    assert value_matches(kind, pattern, value) is expected


NET_ADMIN = [[
    ("Image", [("glob", "*\\net.exe")]),
    ("CommandLine", [("glob", "*user /add*"), ("glob", "*localgroup administrators*")]),
]]
NET = "C:\\Windows\\System32\\net.exe"


@pytest.mark.parametrize("event, expected", [
    ({"Image": NET, "CommandLine": "net user /add bob"}, True),
    ({"Image": NET, "CommandLine": "net localgroup administrators"}, True),     # the second value
    ({"Image": NET, "CommandLine": "net view"}, False),                         # second field fails
    ({"Image": "C:\\Windows\\cmd.exe", "CommandLine": "net user /add bob"}, False),   # first field fails
    ({"CommandLine": "net user /add bob"}, False),                              # a field is missing
    ({}, False),
])
def test_selection_matches(event, expected):
    assert selection_matches(NET_ADMIN, event) is expected


def test_in_a_list_of_maps_one_map_is_enough_and_it_must_fit_as_a_whole():
    groups = [[("Image", [("glob", "*\\a.exe")]), ("User", [("glob", "x")])], [("Image", [("glob", "*\\b.exe")])]]
    assert selection_matches(groups, {"Image": "c:\\a.exe", "User": "x"}) is True
    assert selection_matches(groups, {"Image": "c:\\b.exe", "User": "y"}) is True
    assert selection_matches(groups, {"Image": "c:\\a.exe", "User": "y"}) is False      # half of the first map


def test_missing_field_never_matches_even_a_star():
    anything = [[("ParentImage", [("glob", "*")])]]
    assert selection_matches(anything, {"Image": NET}) is False


def test_null_field_counts_as_missing():
    anything = [[("ParentImage", [("glob", "*")])]]
    assert selection_matches(anything, {"ParentImage": None}) is False


@pytest.mark.parametrize("event, expected", [
    ({}, True), ({"ParentImage": None}, True), ({"ParentImage": ""}, False), ({"ParentImage": "a.exe"}, False)])
def test_null_asks_for_a_field_that_is_missing_or_null(event, expected):
    assert selection_matches([[("ParentImage", [("null", "")])]], event) is expected


def test_null_can_stand_beside_other_values():
    no_parent = [[("ParentImage", [("null", ""), ("glob", "-")])]]
    events = [{}, {"ParentImage": "-"}, {"ParentImage": "a"}]
    assert [selection_matches(no_parent, event) for event in events] == [True, True, False]


@pytest.mark.parametrize("value", [["a", "b"], {"k": "v"}])
def test_nested_value_is_refused(value):
    with pytest.raises(DataLoadError):
        selection_matches(NET_ADMIN, {"Image": value, "CommandLine": "net view"})


def test_glob_for_builds_the_pattern_from_the_parts():
    assert glob_for(SigmaString("whoami")) == "whoami"
    assert glob_for(SigmaString("*\\whoami.exe")) == "*\\whoami.exe"
    assert glob_for(SigmaString("a?c*")) == "a?c*"


@pytest.mark.parametrize("text", ["del \\*.\\*", "what\\?", "100\\*"])
def test_glob_for_refuses_a_real_star_or_question_mark(text):
    with pytest.raises(UnsupportedRuleError):
        glob_for(SigmaString(text))


def test_glob_for_refuses_a_placeholder():
    with pytest.raises(UnsupportedRuleError):
        glob_for(SigmaString("%admins%").insert_placeholders())


def test_patterns_for_accepts_text_numbers_null_and_regex():
    assert patterns_for(SigmaString("*whoami*")) == [("glob", "*whoami*")]
    assert patterns_for(SigmaNumber(4688)) == [("glob", "4688")]
    assert patterns_for(SigmaNull()) == [("null", "")]
    assert patterns_for(SigmaRegularExpression("who.mi$")) == [("regex", "who.mi$")]


def test_patterns_for_keeps_a_regex_as_it_was_written():
    assert patterns_for(SigmaRegularExpression(r"\\(cmd|pwsh)\.exe\s*$")) == [("regex", r"\\(cmd|pwsh)\.exe\s*$")]


def test_patterns_for_puts_the_flags_into_the_regex():
    flags = {SigmaRegularExpressionFlag.IGNORECASE, SigmaRegularExpressionFlag.DOTALL}
    assert patterns_for(SigmaRegularExpression("who.mi$", flags)) == [("regex", "(?is)who.mi$")]


def test_patterns_for_unfolds_a_value_in_several_spellings():
    assert patterns_for(SigmaExpansion([SigmaString("-a"), SigmaString("/a")])) == [("glob", "-a"), ("glob", "/a")]


CASED = SigmaCasedString("Foo")


@pytest.mark.parametrize("value", [CASED, SigmaExpansion([SigmaString("a"), CASED])], ids=["alone", "in an expansion"])
def test_patterns_for_refuses_a_subclass(value):
    with pytest.raises(UnsupportedRuleError):
        patterns_for(value)


def test_normalize_whoami(make_rule):
    rule = make_rule(r"""
        selection_img:
            Image|endswith: '\whoami.exe'
        selection_cli:
            CommandLine|contains: 'whoami'
        condition: selection_img or selection_cli
    """)
    selections, condition = normalize(rule)
    assert selections == {
        "selection_img": [[("Image", [("glob", "*\\whoami.exe")])]],
        "selection_cli": [[("CommandLine", [("glob", "*whoami*")])]],
    }
    assert condition == "selection_img or selection_cli"


def test_normalize_value_list_is_one_predicate(make_rule):
    rule = make_rule("""
        selection:
            CommandLine|contains:
                - 'user /add'
                - 'localgroup'
        condition: selection
    """)
    selections, _ = normalize(rule)
    assert selections["selection"] == [[
        ("CommandLine", [("glob", "*user /add*"), ("glob", "*localgroup*")]),
    ]]


def test_normalize_all_makes_one_predicate_per_value(make_rule):
    rule = make_rule("""
        selection:
            CommandLine|contains|all:
                - 'user /add'
                - 'localgroup'
        condition: selection
    """)
    selections, _ = normalize(rule)
    assert selections["selection"] == [[
        ("CommandLine", [("glob", "*user /add*")]),
        ("CommandLine", [("glob", "*localgroup*")]),
    ]]


def test_normalize_all_with_spellings_wants_one_spelling_of_every_value(make_rule):
    rule = make_rule("""
        selection:
            CommandLine|contains|all|windash: [' -a', ' -b']
        condition: selection
    """)
    group = normalize(rule)[0]["selection"][0]
    assert [field for field, _ in group] == ["CommandLine", "CommandLine"]          # two values, so two predicates
    assert ("glob", "* /a*") in group[0][1] and ("glob", "* -b*") in group[1][1]    # each with all of its spellings


def test_normalize_list_of_maps_is_one_group_per_map(make_rule):
    rule = make_rule(r"""
        selection:
            - Image|endswith: '\a.exe'
              User: 'x'
            - Image|endswith: '\b.exe'
        condition: selection
    """)
    assert normalize(rule)[0]["selection"] == [
        [("Image", [("glob", "*\\a.exe")]), ("User", [("glob", "x")])],
        [("Image", [("glob", "*\\b.exe")])],
    ]


def test_normalize_number_and_regex(make_rule):
    rule = make_rule("""
        selection:
            EventID: 4688
            CommandLine|re: 'who.mi$'
        condition: selection
    """)
    selections, _ = normalize(rule)
    assert selections["selection"] == [[
        ("EventID", [("glob", "4688")]),
        ("CommandLine", [("regex", "who.mi$")]),
    ]]


def one_test(field_test):
    """The detection part of a rule with one selection that holds one field test."""
    return f"selection:\n    {field_test}\ncondition: selection\n"


@pytest.mark.parametrize("field_test", [
    "DestinationIp|cidr: '10.0.0.0/8'",
    "Signed: true",
    "Image|cased: 'Foo'",
    "Created|hour: 3",                                # a number that means "the hour of a timestamp"
    r"CommandLine|contains: 'del \*.\*'",             # a real star
    "User|expand: '%admins%'",                        # a placeholder
    "CommandLine|re|expand: '%tool%.*'",              # a placeholder in a regular expression
    "User|neq: 'SYSTEM'",                             # a negated test
    "Image: []",                                      # no value at all
])
def test_normalize_refuses_a_field_test_that_is_out_of_scope(make_rule, field_test):
    with pytest.raises(UnsupportedRuleError):
        normalize(make_rule(one_test(field_test)))


KEYWORD_AMONG_MAPS = r"""
    selection:
        - Image|endswith: '\a.exe'
        - 'evil'
    condition: selection
"""
LIST_IN_A_LIST = r"""
    selection:
        - - Image|endswith: '\a.exe'
          - Image|endswith: '\b.exe'
        - Image|endswith: '\c.exe'
    condition: selection
"""
KEYWORDS = """
    selection:
        - 'evil'
    condition: selection
"""
TWO_CONDITIONS = """
    selection:
        Image: 'a'
    other:
        Image: 'b'
    condition:
        - selection
        - other
"""


@pytest.mark.parametrize(
    "detection",
    [KEYWORDS, KEYWORD_AMONG_MAPS, LIST_IN_A_LIST, TWO_CONDITIONS],
    ids=["keywords", "a keyword among maps", "a list in a list", "two conditions"],
)
def test_normalize_refuses_a_rule_shape_that_is_out_of_scope(make_rule, detection):
    with pytest.raises(UnsupportedRuleError):
        normalize(make_rule(detection))


TWO_SELECTIONS = """
    selection:
        Image: 'a'
    other:
        Image: 'b'
    condition: """


@pytest.mark.parametrize("condition", ["selection and", "selection AND other", "selektion", "5", ""])
def test_normalize_lets_pysigma_judge_the_condition(make_rule, condition):
    with pytest.raises(RuleLoadError):
        normalize(make_rule(TWO_SELECTIONS + condition))


def test_lex_names_and_keywords():
    assert lex("selection and not filter") == [
        ("IDENT", "selection"), ("AND", "and"), ("NOT", "not"), ("IDENT", "filter"), ("EOF", ""),
    ]


def test_lex_quantifiers_and_parentheses():
    assert lex("1 of sel_* or (all of them)") == [
        ("QUANT", "1"), ("OF", "of"), ("IDENT", "sel_*"), ("OR", "or"),
        ("LPAREN", "("), ("QUANT", "all"), ("OF", "of"), ("THEM", "them"), ("RPAREN", ")"),
        ("EOF", ""),
    ]
    assert lex("any of them")[0] == ("QUANT", "any")


def kinds(text):
    return [kind for kind, _ in lex(text)]


def test_lex_needs_no_spaces_around_parentheses():
    assert kinds("  a   and(b or c)  ") == ["IDENT", "AND", "LPAREN", "IDENT", "OR", "IDENT", "RPAREN", "EOF"]


def test_lex_keywords_are_lower_case_only():
    assert kinds("a AND b") == ["IDENT", "IDENT", "IDENT", "EOF"]      # AND is read as a name


def test_lex_empty_text_is_only_the_end_marker():
    assert lex("") == [("EOF", "")]


@pytest.mark.parametrize("text", [
    "selection and !filter",
    "selection | count() > 5",          # an old way to count events. Sigma has removed it.
    "sel-a and sel-b",                  # a hyphen in a name: this engine refuses it
    "a, b",
])
def test_lex_refuses_unknown_characters(text):
    with pytest.raises(SyntaxError):
        lex(text)


def tree(text):
    return Parser(lex(text)).parse()


A, B, C = ("ident", "a"), ("ident", "b"), ("ident", "c")


@pytest.mark.parametrize("text, expected", [
    ("a", A),
    ("a and b", ("and", A, B)),
    ("a or b", ("or", A, B)),
    ("a or b and c", ("or", A, ("and", B, C))),          # and binds tighter than or
    ("a and b or c", ("or", ("and", A, B), C)),
    ("a and b and c", ("and", ("and", A, B), C)),        # a chain is grouped from the left
    ("a or b or c", ("or", ("or", A, B), C)),
])
def test_parser_and_or(text, expected):
    assert tree(text) == expected


@pytest.mark.parametrize("text", ["", "a and", "and a", "a b", "a or or b", "a AND b"])
def test_parser_refuses_malformed_text(text):
    with pytest.raises(SyntaxError):
        tree(text)


@pytest.mark.parametrize("text, expected", [
    ("not a", ("not", A)),
    ("not not a", ("not", ("not", A))),
    ("not a and b", ("and", ("not", A), B)),             # not binds tighter than and
    ("a and not b", ("and", A, ("not", B))),
    ("(a)", A),                                          # parentheses leave no trace in the tree
    ("(a or b) and c", ("and", ("or", A, B), C)),
    ("a or (b and c)", ("or", A, ("and", B, C))),        # the same tree as without the parentheses
    ("not (a or b)", ("not", ("or", A, B))),
    ("((a))", A),
])
def test_parser_not_and_parentheses(text, expected):
    assert tree(text) == expected


@pytest.mark.parametrize("text", ["(a", "a)", "()", "not", "(a or) b", "a not b"])
def test_parser_refuses_unbalanced_or_incomplete_text(text):
    with pytest.raises(SyntaxError):
        tree(text)


@pytest.mark.parametrize("text, expected", [
    ("1 of sel_*", ("quant", "any", "sel_*")),
    ("any of sel_*", ("quant", "any", "sel_*")),
    ("all of sel_*", ("quant", "all", "sel_*")),
    ("1 of them", ("quant", "any", "them")),
    ("all of them", ("quant", "all", "them")),
    ("1 of sel_* and not filter", ("and", ("quant", "any", "sel_*"), ("not", ("ident", "filter")))),
    ("not 1 of filter_*", ("not", ("quant", "any", "filter_*"))),
])
def test_parser_quantifiers(text, expected):
    assert tree(text) == expected


def test_parse_condition_returns_the_tree():
    assert parse_condition("selection and not filter") == (
        "and", ("ident", "selection"), ("not", ("ident", "filter")),
    )


@pytest.mark.parametrize("text", ["", "a and", "(a", "a b", "1 them", "selection and !filter"])
def test_parse_condition_turns_bad_text_into_a_rule_error(text):
    with pytest.raises(RuleLoadError):
        parse_condition(text)


WORDS = ["a", "b", "sel_*", "and", "or", "not", "(", ")", "1", "all", "of", "them"]
ALLOWED = ("a", "b", "sel_*", "them")       # the only things a tree may mention


def short_conditions():
    """Every text of up to four words from WORDS."""
    for length in range(5):                           # 0, 1, 2, 3 and 4 words
        for words in itertools.product(WORDS, repeat=length):
            yield " ".join(words)


def names_in(node):
    """Every selection name and name pattern that a tree mentions."""
    if node[0] in ("ident", "quant"):
        return [node[-1]]                             # in both shapes the name is the last item
    names = []
    for child in node[1:]:                            # "not" has one child, "and" and "or" have two
        names += names_in(child)
    return names


def attack():
    """Give the parser every short condition. Return what crashed it, and what it accepted without sense."""
    crashes, nonsense = [], []
    for text in short_conditions():
        try:
            tree = parse_condition(text)
        except RuleLoadError:
            continue                                  # a refusal is a correct answer
        except Exception as e:                        # any other error is a bug in the parser
            crashes.append((text, type(e).__name__))
            continue
        if any(name not in ALLOWED for name in names_in(tree)):
            nonsense.append((text, tree))
    return crashes, nonsense


def test_no_short_condition_crashes_the_parser():
    crashes, _ = attack()
    assert crashes == []


def test_no_short_condition_is_accepted_as_nonsense():
    _, nonsense = attack()
    assert nonsense == []


@pytest.mark.parametrize("text", ["1 of", "1 of )", "1 of and", "all of 1"])
def test_quantifier_needs_a_name_or_them(text):
    with pytest.raises(RuleLoadError):
        parse_condition(text)


NAMES = ["sel_a_win", "sel_b_win", "sel_c", "filter", "_helper"]


@pytest.mark.parametrize("pattern, expected", [
    ("them", ["sel_a_win", "sel_b_win", "sel_c", "filter"]),      # every name, except the one with _
    ("sel_*", ["sel_a_win", "sel_b_win", "sel_c"]),
    ("sel_*_win", ["sel_a_win", "sel_b_win"]),                    # a star in the middle
    ("*_win", ["sel_a_win", "sel_b_win"]),
    ("*", ["sel_a_win", "sel_b_win", "sel_c", "filter"]),         # a pattern never picks up a _ name
    ("SEL_*", []),                                                # names are compared exactly
    ("nothing_*", []),
    ("filter", ["filter"]),                                       # no star: the name itself
    ("_helper", ["_helper"]),                                     # by its full name, a _ selection can be used
])
def test_resolve(pattern, expected):
    assert resolve(pattern, NAMES) == expected


SELECTIONS = {
    "sel_img": [[("Image", [("glob", "*\\whoami.exe")])]],
    "sel_cli": [[("CommandLine", [("glob", "*whoami*")])]],
    "filter": [[("User", [("glob", "SYSTEM")])]],
}
WHOAMI = {"Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /all", "User": "alice"}
AS_SYSTEM = {"Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /all", "User": "SYSTEM"}
VIA_CMD = {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c whoami", "User": "alice"}
HARMLESS = {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c dir", "User": "alice"}


@pytest.mark.parametrize("condition, event, expected", [
    ("sel_img", WHOAMI, True),
    ("sel_img", HARMLESS, False),
    ("sel_img and sel_cli", WHOAMI, True),
    ("sel_img and sel_cli", VIA_CMD, False),
    ("sel_img or sel_cli", VIA_CMD, True),
    ("sel_img or sel_cli", HARMLESS, False),
    ("not filter", WHOAMI, True),
    ("sel_img and not filter", WHOAMI, True),
    ("sel_img and not filter", AS_SYSTEM, False),                   # the filter takes the event out
    ("1 of sel_*", VIA_CMD, True),
    ("all of sel_*", VIA_CMD, False),
    ("all of sel_*", WHOAMI, True),
    ("1 of them", HARMLESS, False),
    ("all of them", AS_SYSTEM, True),
    ("sel_img or sel_cli and not filter", AS_SYSTEM, True),         # sel_img or (sel_cli and not filter)
    ("(sel_img or sel_cli) and not filter", AS_SYSTEM, False),      # the parentheses change the answer
])
def test_evaluate(condition, event, expected):
    assert evaluate(parse_condition(condition), event, SELECTIONS) is expected


def test_evaluate_stops_as_soon_as_the_answer_is_known():
    missing = ("ident", "no_such_selection")
    assert evaluate(("and", ("ident", "sel_img"), missing), HARMLESS, SELECTIONS) is False
    assert evaluate(("or", ("ident", "sel_img"), missing), WHOAMI, SELECTIONS) is True


def test_evaluate_refuses_a_node_it_does_not_know():
    with pytest.raises(ValueError):
        evaluate(("xor", A, B), WHOAMI, SELECTIONS)


@pytest.mark.parametrize("condition", [
    "sel_img",
    "sel_img and not filter",
    "not (sel_img or sel_cli)",
    "1 of sel_*",
    "all of them",
    "1 of filter",                      # a quantifier with a plain name is allowed
])
def test_validate_condition_accepts_what_exists(condition):
    validate_condition(parse_condition(condition), SELECTIONS)        # must not raise


@pytest.mark.parametrize("condition", [
    "typo",
    "sel_img and typo",
    "not typo",
    "1 of typo",                        # pySigma lets this one pass
    "all of nothing_*",                 # ...and this one
    "sel_img or 1 of nothing_*",
    "sel_*",                            # a name pattern is only allowed after "of"
])
def test_validate_condition_refuses_what_does_not_exist(condition):
    with pytest.raises(RuleLoadError):
        validate_condition(parse_condition(condition), SELECTIONS)


def test_validate_condition_refuses_them_when_every_name_is_hidden():
    with pytest.raises(RuleLoadError):
        validate_condition(parse_condition("1 of them"), {"_helper": []})
