"""The matcher: does one event satisfy the detection part of a Sigma rule?

pySigma reads the rule. This file turns it into a small model of its own (normalize), reads the condition with a parser
of its own (lex, Parser), and walks both of them for an event (evaluate). What it does not support, it refuses by name.
"""

import re
from collections.abc import Iterable
from fnmatch import fnmatchcase
from typing import Any

from sigma.conditions import ConditionAND
from sigma.exceptions import SigmaError
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule
from sigma.types import (
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SigmaType,
    SpecialChars,
)

from backstop.errors import DataLoadError, RuleLoadError, UnsupportedRuleError
from backstop.limits import Limits
from backstop.regex import found_in

Pattern = tuple[str, str]  # (kind, text). The kind is "glob", "regex" or "null"
Predicate = tuple[str, list[Pattern]]  # (field, patterns). ANY ONE of the patterns may match
Group = list[Predicate]  # EVERY predicate must match
Selections = dict[str, list[Group]]  # name -> groups. ANY ONE of the groups may match
Token = tuple[str, str]  # (kind, text)
Node = tuple[Any, ...]  # a tree: ("ident", name), ("not", child), ("and", left, right), ...

TOKEN = r"\(|\)|[\w*]+"  # noqa: S105 - a parenthesis, or a run of letters, digits, _ and *
LIMITS = Limits()


# ---- one value -----------------------------------------------------------------------------------------------------
def wildcard_match(pattern: str, text: str) -> bool:
    """Case-insensitive glob: * = any run of characters, ? = exactly one."""
    p = pattern.lower()
    s = text.lower()
    i = j = 0  # i walks through the text, j through the pattern
    star = -1  # where the last * of the pattern was
    mark = 0  # where in the text that * began
    steps = 0  # going back costs time. In the worst case, every character of the text meets every one of the pattern
    while i < len(s):
        steps += 1
        if steps > LIMITS.max_steps:
            raise DataLoadError(f"a pattern of {len(p)} characters takes too long on a value of {len(s)} characters")
        if j < len(p) and p[j] == "*":
            star = j
            mark = i
            j += 1  # for now, let the * stand for nothing
        elif j < len(p) and p[j] in (s[i], "?"):
            i += 1
            j += 1  # one character of each is used up
        elif star != -1:
            j = star + 1  # go back: the last * takes one more character of the text
            mark += 1
            i = mark
        else:
            return False  # a mismatch, and no * to go back to
    while j < len(p) and p[j] == "*":  # what is left of the pattern may only be stars
        j += 1
    return j == len(p)


def value_matches(kind: str, pattern: str, value: object) -> bool:
    """Does the value of a field fit one pattern? Every value is compared as text: the number 4688 is "4688"."""
    if kind == "null":
        return False  # there is a value, so it is not null
    return found_in(pattern, str(value)) if kind == "regex" else wildcard_match(pattern, str(value))


# ---- one selection -------------------------------------------------------------------------------------------------
def predicate_matches(predicate: Predicate, event: dict[str, Any]) -> bool:
    """Does a field of the event fit one of the patterns? A field that is missing, or null, fits only `null`."""
    field, patterns = predicate
    value = event.get(field)
    if value is None:
        return ("null", "") in patterns
    if isinstance(value, (list, dict)):
        raise DataLoadError(f"field {field!r} holds a list or an object; nested values are out of scope")
    return any(value_matches(kind, text, value) for kind, text in patterns)


def selection_matches(groups: list[Group], event: dict[str, Any]) -> bool:
    """A selection is one map of field tests, or a list of maps. One map is enough, and in it every test must fit."""
    return any(all(predicate_matches(predicate, event) for predicate in group) for group in groups)


# ---- from pySigma's rule to the model above ------------------------------------------------------------------------
def glob_for(value: SigmaString) -> str:
    """The parts of a pySigma text -> the text of a glob pattern."""
    text = ""
    for part in value.s:
        if part is SpecialChars.WILDCARD_MULTI:
            text += "*"
        elif part is SpecialChars.WILDCARD_SINGLE:
            text += "?"
        elif isinstance(part, str) and "*" not in part and "?" not in part:
            text += part
        else:  # a real * or ?, or a placeholder
            raise UnsupportedRuleError("a value with an escaped wildcard or a placeholder is out of scope")
    return text


def patterns_for(value: SigmaType) -> list[Pattern]:
    """One pySigma value -> the patterns of which one must match. That is one pattern, except for an expanded value."""
    if type(value) is SigmaString:  # the exact type: a subclass such as SigmaCasedString means something else
        return [("glob", glob_for(value))]
    if type(value) is SigmaNumber:
        return [("glob", str(value))]
    if type(value) is SigmaNull:
        return [("null", "")]
    if type(value) is SigmaExpansion:  # |windash and |base64offset: one value in several spellings
        return [pattern for spelling in value.values for pattern in patterns_for(spelling)]
    if type(value) is SigmaRegularExpression:
        if value.contains_placeholder():
            raise UnsupportedRuleError("a regular expression with a placeholder is out of scope")
        flags = "".join(sorted(value.sigma_to_re_flag[flag] for flag in value.flags))
        return [("regex", f"(?{flags}){value.regexp}" if flags else str(value.regexp))]
    raise UnsupportedRuleError(f"value type {type(value).__name__} is out of scope")


def group_for(items: Iterable[SigmaDetectionItem | SigmaDetection]) -> Group:
    """One map of field tests -> predicates."""
    group: Group = []
    for item in items:
        if isinstance(item, SigmaDetection):
            raise UnsupportedRuleError("a list of maps inside another list is out of scope")
        if item.field is None:
            raise UnsupportedRuleError("keyword (fieldless) selections are out of scope")
        if item.negated:
            raise UnsupportedRuleError("the |neq modifier is out of scope")
        if not item.value:
            raise UnsupportedRuleError("a field test with an empty list of values is out of scope")
        choices = [patterns_for(value) for value in item.value]
        if item.value_linking is ConditionAND:  # |all: every value must match, so each one is a predicate of its own
            group.extend((item.field, patterns) for patterns in choices)
        else:  # any value may match, so all of them go into one predicate
            group.append((item.field, [pattern for patterns in choices for pattern in patterns]))
    return group


def normalize(rule: SigmaRule) -> tuple[Selections, str]:
    """pySigma's rule -> ({name of a selection: its groups}, the text of the condition)."""
    selections: Selections = {}
    for name, detection in rule.detection.detections.items():
        maps = [item for item in detection.detection_items if isinstance(item, SigmaDetection)]
        if len(maps) == len(detection.detection_items):  # a list of maps
            selections[name] = [group_for(one.detection_items) for one in maps]
        else:
            selections[name] = [group_for(detection.detection_items)]
    conditions = rule.detection.parsed_condition
    if len(conditions) != 1:
        raise UnsupportedRuleError("a rule with several conditions is out of scope")
    condition = conditions[0].condition
    if isinstance(condition, str) and len(re.findall(TOKEN, condition)) > LIMITS.max_condition_tokens:
        raise RuleLoadError(f"the condition has more than {LIMITS.max_condition_tokens} words and parentheses")
    try:
        conditions[0].parse()  # pySigma checks a condition only when it is asked to
    except SigmaError as e:
        raise RuleLoadError(f"pySigma rejects the condition {condition!r}: {e}") from e
    except TypeError as e:
        raise RuleLoadError(f"the condition of the rule is not text: {condition!r}") from e
    except RecursionError as e:  # about twenty parentheses inside each other are enough
        raise RuleLoadError("the condition is nested deeper than pySigma can follow") from e
    return selections, condition


# ---- the condition is a small language -----------------------------------------------------------------------------
def lex(text: str) -> list[Token]:
    """Condition text -> tokens. A character that is not part of the language is refused."""
    leftover = re.sub(TOKEN + r"|\s", "", text)  # take away every token and all white space
    if leftover:
        raise SyntaxError(f"unexpected character {leftover[0]!r}")
    tokens: list[Token] = []
    for raw in re.findall(TOKEN, text):
        if raw in ("and", "or", "not", "of", "them"):
            tokens.append((raw.upper(), raw))  # a keyword: its kind is the word in capitals
        elif raw == "(":
            tokens.append(("LPAREN", raw))
        elif raw == ")":
            tokens.append(("RPAREN", raw))
        elif raw in ("1", "any", "all"):
            tokens.append(("QUANT", raw))  # the start of "1 of ..." and "all of ..."
        else:
            tokens.append(("IDENT", raw))  # the name of a selection, or a pattern for names
    tokens.append(("EOF", ""))  # the end marker
    return tokens


class Parser:
    """Tokens -> tree. One method for each rule of the grammar, and the loosest binding is on the outside."""

    def __init__(self, tokens: list[Token]) -> None:
        self.tokens = tokens
        self.i = 0  # the position of the current token

    def peek(self) -> str:
        return self.tokens[self.i][0]  # the kind of the current token. This does not move

    def eat(self, kind: str) -> str:
        found, text = self.tokens[self.i]
        if found != kind:
            raise SyntaxError(f"expected {kind}, got {text!r}" if text else f"expected {kind}, got the end")
        self.i += 1  # move on to the next token
        return text

    def parse(self) -> Node:
        node = self.or_expr()
        self.eat("EOF")  # nothing may follow the expression
        return node

    def or_expr(self) -> Node:
        node = self.and_expr()
        while self.peek() == "OR":
            self.eat("OR")
            node = ("or", node, self.and_expr())
        return node

    def and_expr(self) -> Node:
        node = self.not_expr()
        while self.peek() == "AND":
            self.eat("AND")
            node = ("and", node, self.not_expr())
        return node

    def not_expr(self) -> Node:
        if self.peek() == "NOT":
            self.eat("NOT")
            return ("not", self.not_expr())  # it calls itself: this is what reads "not not a"
        return self.primary()

    def primary(self) -> Node:
        if self.peek() == "LPAREN":
            self.eat("LPAREN")
            node = self.or_expr()  # inside parentheses the language starts again
            self.eat("RPAREN")
            return node
        if self.peek() == "QUANT":
            mode = "all" if self.eat("QUANT") == "all" else "any"
            self.eat("OF")
            return ("quant", mode, self.eat("THEM" if self.peek() == "THEM" else "IDENT"))
        return ("ident", self.eat("IDENT"))


def parse_condition(text: str) -> Node:
    """Condition text -> tree. A condition that cannot be read is a broken rule."""
    try:
        return Parser(lex(text)).parse()
    except SyntaxError as e:
        raise RuleLoadError(f"invalid condition {text!r}: {e}") from e


# ---- the answer for one event --------------------------------------------------------------------------------------
def resolve(pattern: str, names: Iterable[str]) -> list[str]:
    """The selections that the pattern in "1 of ..." or "all of ..." stands for."""
    visible = [name for name in names if not name.startswith("_")]  # a pattern never picks up a _name
    if pattern == "them":
        return visible
    if "*" in pattern:
        return [name for name in visible if fnmatchcase(name, pattern)]
    return [pattern]  # one selection, by its name


def evaluate(node: Node, event: dict[str, Any], selections: Selections) -> bool:
    """Is the condition true for this one event?"""
    tag = node[0]
    if tag == "ident":
        return selection_matches(selections[node[1]], event)
    if tag == "and":
        return evaluate(node[1], event, selections) and evaluate(node[2], event, selections)
    if tag == "or":
        return evaluate(node[1], event, selections) or evaluate(node[2], event, selections)
    if tag == "not":
        return not evaluate(node[1], event, selections)
    if tag == "quant":
        results = (selection_matches(selections[name], event) for name in resolve(node[2], selections))
        return all(results) if node[1] == "all" else any(results)
    raise ValueError(f"unknown node: {node}")


def validate_condition(node: Node, selections: Selections) -> None:
    """Refuse a condition that names or selects nothing that exists, before any event is read."""
    tag = node[0]
    if tag == "ident":
        if node[1] not in selections:
            raise RuleLoadError(f"the condition names a selection that does not exist: {node[1]!r}")
    elif tag == "quant":
        targets = resolve(node[2], selections)
        if not targets or any(name not in selections for name in targets):  # "all of nothing" would always be true
            raise RuleLoadError(f"the condition has a quantifier that selects nothing: {node[2]!r}")
    else:  # "not", "and", "or": look at the children
        for child in node[1:]:
            validate_condition(child, selections)
