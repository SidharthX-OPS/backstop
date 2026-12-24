"""The engine: one rule, a stream of events, one answer."""

from collections.abc import Callable, Iterable, Iterator
from typing import Any

from sigma.rule import SigmaRule

from backstop.errors import DataLoadError
from backstop.logsource import belongs
from backstop.matcher import evaluate, normalize, parse_condition, validate_condition

Event = dict[str, Any]


def answers(rule: SigmaRule, events: Iterable[Event]) -> Iterator[tuple[int, Event, bool]]:
    """(its number in the log, the event, does it satisfy the rule?) for each event that the rule asks about."""
    selections, condition = normalize(rule)  # the rule is set up once, and a broken one is refused here...
    tree = parse_condition(condition)
    validate_condition(tree, selections)
    for number, event in enumerate(events, start=1):  # ...before the first event is read
        if belongs(rule.logsource, event):  # an event of another kind gets no answer, and is not counted
            yield number, event, evaluate(tree, event, selections)


def rule_fires(rule: SigmaRule, events: Iterable[Event]) -> bool:
    """Does at least one event satisfy the rule? A log without an event for the rule gets no answer."""
    asked = False
    for _, _, matched in answers(rule, events):
        if matched:
            return True  # the first event that satisfies the rule decides, and the rest is not read
        asked = True
    if not asked:  # silence about nothing is not an answer
        raise DataLoadError("the log holds no event that the rule asks about: nothing was tested")
    return False


def count_matches(
    rule: SigmaRule, events: Iterable[Event], tell: Callable[[int, Event], None] | None = None
) -> tuple[int, int]:
    """(matched, total): how many events satisfy the rule, and how many the rule was asked about.

    `tell` is called with the number and the event of each match."""
    matched = total = 0
    for number, event, answer in answers(rule, events):  # no early end: every event is counted
        total += 1
        matched += answer
        if answer and tell:
            tell(number, event)
    return matched, total


def asked_fields(rule: SigmaRule) -> list[str]:
    """The fields that a rule asks for, each of them once."""
    selections, _ = normalize(rule)
    return list(dict.fromkeys(field for groups in selections.values() for group in groups for field, _ in group))
