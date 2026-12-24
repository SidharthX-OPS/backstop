"""The part of Backstop that judges: a label and what the rule did become an outcome, and outcomes become numbers.

A label says what is in the log, and what the rule should do about it:

    label     the attack is in the log    the rule should    it fires    it stays silent
    fire      yes                         fire               TP          FN
    missed    yes                         fire, and is       TP          FN
                                          known not to
    silent    no                          stay silent        FP          TN
"""

from collections.abc import Iterable
from typing import Any

from backstop.engine import rule_fires
from backstop.errors import BackstopError
from backstop.manifest import OUTCOMES, Case
from backstop.readers import load_rule, read_events

WANTED = {"fire": "TP", "silent": "TN", "missed": "FN"}  # label -> the outcome that fits it
ATTACK = {"TP", "FN"}  # the outcomes of a log that holds the attack
RIGHT = {"TP", "TN"}  # the outcomes in which the rule was right


def classify(expect: str, fired: bool) -> str:
    """A label, and what the rule did -> one of the four outcomes."""
    if expect == "silent":
        return "FP" if fired else "TN"
    return "TP" if fired else "FN"


def as_labelled(expect: str, outcome: str) -> bool:
    """Did the rule do what the label says? A known miss keeps its label by missing."""
    return WANTED[expect] == outcome


def run_case(case: Case) -> str:
    """Run the rule of a case on its log -> the outcome."""
    try:
        return classify(case.expect, rule_fires(load_rule(case.rule), read_events(case.log)))
    except BackstopError as e:  # the same error, with the name of the case in front
        raise type(e)(f"case {case.id}: {e}") from e


def run_corpus(cases: Iterable[Case]) -> dict[str, str]:
    """Run every case: id -> outcome. One case without an answer means that the corpus has no answer."""
    return {case.id: run_case(case) for case in cases}


def measure(outcomes: Iterable[str]) -> dict[str, Any]:
    """Outcomes -> how often each of them came, precision and recall. A ratio with nothing below the line is None."""
    found = list(outcomes)
    counts = {name: found.count(name) for name in OUTCOMES}
    fired, attacks = counts["TP"] + counts["FP"], counts["TP"] + counts["FN"]
    return {
        "counts": counts,
        "precision": counts["TP"] / fired if fired else None,  # of the times it fired, how often was it an attack?
        "recall": counts["TP"] / attacks if attacks else None,  # of the attacks, how many did it catch?
    }


def diff_runs(before: dict[str, str], now: dict[str, str]) -> dict[str, list[tuple[str, str, str]]]:
    """What changed between two runs. Every case that changed is in one of five lists, as (id, before, now)."""
    changes: dict[str, list[tuple[str, str, str]]] = {
        "worse": [],  # the same claim about the log, and the rule was right and is wrong
        "relabelled": [],  # the label now says the opposite about the log. The rule did not get better by that
        "gone": [],
        "better": [],  # the same claim about the log, and the rule was wrong and is right
        "new": [],
    }
    for case_id in sorted(before.keys() | now.keys()):
        old, new = before.get(case_id, ""), now.get(case_id, "")
        if old == new:
            continue
        if not old:
            kind = "new"
        elif not new:
            kind = "gone"
        elif (old in ATTACK) != (new in ATTACK):
            kind = "relabelled"
        else:
            kind = "better" if new in RIGHT else "worse"
        changes[kind].append((case_id, old, new))
    return changes
