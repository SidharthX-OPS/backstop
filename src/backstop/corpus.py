"""The part of Backstop that judges: a label and what the rule did become an outcome, and outcomes become numbers.

A label says what is in the log, and what the rule should do about it:

    label     the attack is in the log    the rule should    it fires    it stays silent
    fire      yes                         fire               TP          FN
    missed    yes                         fire, and is       TP          FN
                                          known not to
    silent    no                          stay silent        FP          TN
"""

import filecmp
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from backstop.engine import rule_fires
from backstop.errors import BackstopError
from backstop.manifest import OUTCOMES, Case
from backstop.readers import load_rule, read_events

WANTED = {"fire": "TP", "silent": "TN", "missed": "FN"}  # label -> the outcome that fits it
WRONG = {  # label -> what to say when the rule did the opposite
    "fire": "should fire, and did not",
    "silent": "should stay silent, and fired",
    "missed": "is labelled missed, and fired. The rule catches it now: change the label to fire",
}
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


# ---- the questions about a run -------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Finding:
    """One thing to say about one case. The text is a sentence without its beginning, which is the name of the case."""

    kind: str  # the outcome of a case that is not as labelled, a list of diff_runs, "exchanged" or "unsaved"
    case_id: str
    text: str

    @property
    def is_bad(self) -> bool:
        """One bad finding makes the answer of the whole run a no."""
        return self.kind not in ("better", "new")


@dataclass(frozen=True)
class Check:
    """One question about a run: what was found, and the line that sums it up."""

    findings: list[Finding]
    verdict: str


def check_labels(cases: list[Case], results: dict[str, str]) -> Check:
    """Did every case do what its label says?"""
    wrong = [case for case in cases if not as_labelled(case.expect, results[case.id])]
    found = [Finding(results[case.id], case.id, WRONG[case.expect]) for case in wrong]
    if found:
        return Check(found, f"NOT AS LABELLED: {len(found)} of {len(cases)} cases did not do what their labels say")
    return Check(found, f"AS LABELLED: {len(cases)} of {len(cases)} cases did what their labels say")


def check_saved(saved: dict[str, str], results: dict[str, str]) -> Check:
    """Did anything get worse since the outcomes were saved?"""
    changes, found = diff_runs(saved, results), []
    for kind, changed in changes.items():
        for case_id, before, now in changed:
            text = f"was {before}, and is {now}"
            if kind == "gone":
                text = f"was {before}"
            elif kind == "new":
                text = f"is {now}"
            elif kind == "relabelled":
                claim = "the attack is in the log" if now in ATTACK else "the attack is not in the log"
                text += f". The label now says that {claim}"
            found.append(Finding(kind, case_id, text))
    if not found:
        return Check(found, "UNCHANGED: every case has its saved outcome")
    counts = ", ".join(f"{len(changed)} {kind}" for kind, changed in changes.items())
    return Check(found, f"{'WORSE THAN SAVED' if any(one.is_bad for one in found) else 'CHANGED'}: {counts}")


def check_questions(before: list[Case], then: Path, cases: list[Case], now: Path) -> Check:
    """Does every case still ask the same rule about the same log? `then` and `now` are the folders of the two corpora.

    Without this question, a rule could break and nobody would notice: change its log until the rule fires again, or let
    the case ask a rule that does fire, and the outcome stays what it was."""
    found, same = [], {case.id: case for case in cases}
    for was in before:
        case = same.get(was.id)
        if case is None:
            continue  # the saved outcomes tell that it is gone
        if not filecmp.cmp(was.log, case.log, shallow=False):
            found.append(Finding("exchanged", case.id, "has another log than before"))
        if was.rule.relative_to(then) != case.rule.relative_to(now):
            old, new = load_rule(was.rule).id, load_rule(case.rule).id
            if old is None or old != new:  # with the same id, the file of the rule only has a new name
                found.append(Finding("exchanged", case.id, "asks another rule than before"))
    if found:
        count = f"{len({one.case_id for one in found})} of {len(cases)} cases"
        return Check(found, f"OTHER QUESTIONS: {count} no longer ask the same rule about the same log")
    return Check(found, "SAME QUESTIONS: every case still asks the same rule about the same log")


def check_file(committed: dict[str, str], results: dict[str, str], outcomes: Path, manifest: Path) -> Check:
    """Does a file of saved outcomes hold the outcomes of this run? If not, the next comparison would start from a state
    that never was, and could miss a step back."""
    changed = [change for changes in diff_runs(committed, results).values() for change in changes]
    found = [
        Finding("unsaved", case_id, f"{'is ' + now if now else 'is gone'}, and the file says {before or 'nothing'}")
        for case_id, before, now in changed
    ]
    if not found:
        return Check(found, f"SAVED: {outcomes.as_posix()} holds these outcomes")
    how = f"backstop corpus {manifest.as_posix()} --save {outcomes.as_posix()}"
    return Check(found, f"NOT SAVED: {outcomes.as_posix()} holds other outcomes. Save these and commit the file: {how}")
