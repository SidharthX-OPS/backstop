"""The engine: one rule, a stream of events, one answer."""

from collections.abc import Iterable, Iterator
from typing import Any

from sigma.rule import SigmaRule

from backstop.errors import DataLoadError
from backstop.logsource import belongs
from backstop.matcher import evaluate, normalize, parse_condition, validate_condition


def answers(rule: SigmaRule, events: Iterable[dict[str, Any]]) -> Iterator[bool]:
    """Does the event satisfy the rule? One answer for each event that the rule asks about."""
    selections, condition = normalize(rule)  # the rule is set up once, and a broken one is refused here...
    tree = parse_condition(condition)
    validate_condition(tree, selections)
    for event in events:  # ...before the first event is read
        if belongs(rule.logsource, event):  # an event of another kind gets no answer, and is not counted
            yield evaluate(tree, event, selections)


def rule_fires(rule: SigmaRule, events: Iterable[dict[str, Any]]) -> bool:
    """Does at least one event satisfy the rule? A log without an event for the rule gets no answer."""
    asked = False
    for matched in answers(rule, events):
        if matched:
            return True  # the first event that satisfies the rule decides, and the rest is not read
        asked = True
    if not asked:  # silence about nothing is not an answer
        raise DataLoadError("the log holds no event that the rule asks about: nothing was tested")
    return False


def count_matches(rule: SigmaRule, events: Iterable[dict[str, Any]]) -> tuple[int, int]:
    """(matched, total): how many events satisfy the rule, and how many the rule was asked about."""
    matched = total = 0
    for answer in answers(rule, events):  # no early end: every event is counted
        total += 1
        matched += answer
    return matched, total
