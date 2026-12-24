"""The doors out of Backstop: what a run says to a terminal, to a person in a browser, and to a build server.

Ids and paths come from strangers, and each of these readers obeys some characters: a terminal an escape, Markdown a |,
the build machine of GitHub a ::. So every text from outside goes through one of three small functions, and arrives as
text.
"""

import re
from dataclasses import dataclass, field
from itertools import takewhile
from pathlib import Path
from xml.etree import ElementTree  # only to write. Reading XML from a stranger would need more care

from backstop.corpus import Check, Finding, measure
from backstop.errors import BackstopError
from backstop.limits import Limits
from backstop.manifest import OUTCOMES, Case
from backstop.readers import has_control, whole_text

WORDS = {"TP": "caught", "FN": "missed", "FP": "false alarm", "TN": "silent"}
MOST_MARKS = 10  # GitHub keeps this many marks of one step, and drops the others without a word...
MOST_LINES = 20  # ...it cuts the text of a mark after 4,096 letters...
MOST_ROWS = 500  # ...and it refuses a summary of more than one megabyte


@dataclass(frozen=True)
class Run:
    """One run of a corpus, with everything that a report says about it."""

    manifest: Path
    earlier: Path  # the folder with the corpus as it was before, or the folder of the manifest
    outcomes: Path  # the file in which the outcomes are saved
    cases: dict[str, Case] = field(default_factory=dict)  # id -> case
    results: dict[str, str] = field(default_factory=dict)  # id -> outcome
    before: dict[str, str] = field(default_factory=dict)  # the outcomes that the run was compared with
    checks: list[Check] = field(default_factory=list)
    no_answer: str = ""  # why there is no answer. Then everything above is empty

    def bad(self) -> dict[str, list[Finding]]:
        """What is wrong, case by case."""
        wrong: dict[str, list[Finding]] = {}
        for check in self.checks:
            for finding in check.findings:
                if finding.is_bad:
                    wrong.setdefault(finding.case_id, []).append(finding)
        return wrong

    def rule_name(self, case: Case) -> str:
        """The path of a rule, as the manifest writes it."""
        return case.rule.relative_to(self.manifest.parent).as_posix()

    def by_rule(self) -> dict[str, list[str]]:
        """The name of every rule -> the outcomes of its cases."""
        found: dict[str, list[str]] = {}
        for case in sorted(self.cases.values(), key=self.rule_name):
            found.setdefault(self.rule_name(case), []).append(self.results[case.id])
        return found


# ---- texts from outside --------------------------------------------------------------------------------------------
def shown(text: str) -> str:
    """Text for a terminal or a build log. Every control character is written out, as \\n for a line break and \\x1b for
    an escape. So whatever a file or a name put into the text, it stays one line, and it gives the terminal no orders.
    Nor GitHub, whose build machine obeys what stands behind a ##[ anywhere in a line."""
    written = (char.encode("unicode_escape").decode("ascii") if has_control(char) else char for char in text)
    return "".join(written).replace("##[", "#\\x23[")


def as_code(text: str) -> str:
    """Text for Markdown, to be read letter by letter. Letters and digits mean nothing there. Anything else does, in one
    place or another, so it is written as its number. GitHub makes a link of a mail address even then, unless a tag
    stands in it."""
    safe = "".join(char if char.isalnum() or char in " -/" else f"&#{ord(char)};" for char in shown(text))
    return f"<code>{safe.replace('&#64;', '&#64;<wbr>')}</code>"


def in_order(text: str, name: bool = False) -> str:
    """Text inside an order to the build machine of GitHub, ::error file=NAME,title=NAME::TEXT. What would end the text
    or the name is written as its number. The % comes first, or it would change the other numbers."""
    for char in "%\r\n:," if name else "%\r\n":
        text = text.replace(char, f"%{ord(char):02X}")
    return text


# ---- a summary, for a person ---------------------------------------------------------------------------------------
def ratio(value: float | None) -> str:
    """A ratio as text. n/a means that there is none, because nothing is below the line."""
    return "n/a" if value is None else f"{value:.2f}"


def in_words(outcome: str | None) -> str:
    return f"{WORDS[outcome]} ({outcome})" if outcome else "-"


def counted(cases: int) -> str:
    return "1 case" if cases == 1 else f"{cases} cases"


def table(head: list[str], rows: list[list[str]]) -> list[str]:
    """The lines of a table in Markdown."""
    lines = ["", *(f"| {' | '.join(line)} |" for line in (head, ["---"] * len(head), *rows[:MOST_ROWS]))]
    if len(rows) > MOST_ROWS:
        lines += ["", f"And {len(rows) - MOST_ROWS} more."]
    return lines


def summary(run: Run) -> str:
    """A run as Markdown: the verdict, what is wrong, and the numbers of every rule."""
    if run.no_answer:
        return f"## Backstop has no answer\n\n{as_code(run.no_answer)}\n"
    bad = run.bad()
    lines = [f"## Backstop: {f'{counted(len(bad))} went wrong' if bad else 'nothing got worse'}", ""]
    lines += [f"- {as_code(check.verdict)}" for check in run.checks]
    if bad:
        rows = []
        for case_id, findings in bad.items():
            label = run.cases[case_id].expect if case_id in run.cases else "-"
            outcomes = [in_words(run.before.get(case_id)), in_words(run.results.get(case_id))]
            rows.append([as_code(case_id), label, *outcomes, "<br>".join(finding.text for finding in findings)])
        lines += table(["Case", "Label", "Before", "Now", "What is wrong"], rows)
    rows = []
    for name, found in run.by_rule().items():
        numbers = measure(found)
        counts = [str(numbers["counts"][outcome]) for outcome in OUTCOMES]
        rows.append([as_code(name), *counts, ratio(numbers["precision"]), ratio(numbers["recall"])])
    lines += table(["Rule", *map(in_words, OUTCOMES), "Precision", "Recall"], rows)
    return "\n".join(lines) + "\n"


# ---- JUnit, for build servers of every kind ------------------------------------------------------------------------
def junit(run: Run) -> str:
    """A run as JUnit XML: every case is a test. A case that is gone is a test that failed."""
    bad = run.bad()
    tests = [(run.rule_name(case), case.id) for case in run.cases.values()]
    tests += [("gone", case_id) for case_id in bad if case_id not in run.cases]
    if run.no_answer:
        tests = [("backstop", "corpus")]
    errors = 1 if run.no_answer else 0
    counts = {"tests": str(len(tests)), "failures": str(len(bad)), "errors": str(errors)}
    root = ElementTree.Element("testsuites")
    suite = ElementTree.SubElement(root, "testsuite", {"name": "backstop", **counts})
    for group, name in tests:
        test = ElementTree.SubElement(suite, "testcase", classname=shown(group), name=shown(name))
        if name in bad:
            ElementTree.SubElement(test, "failure", message="; ".join(finding.text for finding in bad[name]))
        if run.no_answer:
            ElementTree.SubElement(test, "error", message=shown(run.no_answer))
    ElementTree.indent(root)
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ElementTree.tostring(root, encoding="unicode") + "\n"


# ---- marks, for a pull request on GitHub ---------------------------------------------------------------------------
def lines_of(p: Path) -> list[str]:
    """The lines of a file, as GitHub counts them. None at all if it is not there, or cannot be read."""
    try:
        return whole_text(p, Limits()).replace("\r\n", "\n").rstrip("\n").split("\n")
    except (OSError, ValueError, BackstopError):
        return []


def changed_line(now: Path, before: Path) -> int | None:
    """The line to point at in a file that was changed. None if it is the same as before, or new.

    It is the first line that was not there before, and in the detection of a rule if there is one: whoever changes a
    rule often changes its date as well. If lines were only taken out, it is the place where they were."""
    new, old = lines_of(now), lines_of(before)
    if new == old or not old:
        return None
    known = set(old)
    fresh = [number for number, line in enumerate(new, start=1) if line not in known]
    if not fresh:
        same = sum(1 for _ in takewhile(lambda pair: pair[0] == pair[1], zip(new, old, strict=False)))
        return min(same + 1, len(new))
    detection = next((number for number, line in enumerate(new, start=1) if line.startswith("detection:")), 0)
    return next((number for number in fresh if number > detection), fresh[0])


def line_of_case(manifest: Path, case_id: str) -> int:
    """The line of a manifest that names a case, or the first line if none can be found."""
    named = re.compile(rf"\bid: *(['\"]?){re.escape(case_id)}\1 *([,}}#]|$)")
    return next((number for number, line in enumerate(lines_of(manifest), start=1) if named.search(line)), 1)


def place(run: Run, case_id: str, kinds: set[str]) -> tuple[Path, int]:
    """Where to mark what is wrong with a case: a file and a line."""
    if kinds == {"unsaved"}:  # nothing is wrong with the case itself
        return run.outcomes, 1
    if case_id not in run.cases:  # where the manifest lost it
        return run.manifest, changed_line(run.manifest, run.earlier / run.manifest.name) or 1
    suspect = None
    if "exchanged" in kinds:
        suspect = run.cases[case_id].log
    elif kinds & {"worse", "FN", "FP"} and "relabelled" not in kinds:
        suspect = run.cases[case_id].rule
    line = changed_line(suspect, run.earlier / suspect.relative_to(run.manifest.parent)) if suspect else None
    if suspect and line:
        return suspect, line
    return run.manifest, line_of_case(run.manifest, case_id)  # nothing but the case can have changed


def mark(title: str, texts: list[str], where: str = "") -> str:
    """One order to the build machine of GitHub, on one line: show this text, at this place of the pull request."""
    lines = [shown(text) for text in texts]
    if len(lines) > MOST_LINES:
        lines[MOST_LINES - 1 :] = [f"and {len(lines) - MOST_LINES + 1} more: see the summary"]
    text = "\n".join(lines)
    return f"::error {where}title={in_order(title, name=True)}::{in_order(text)}\n"


def marks(run: Run) -> str:
    """A run as orders to the build machine of GitHub. Cases with the same place share a mark."""
    if run.no_answer:
        return mark("Backstop has no answer", [run.no_answer])
    found: dict[tuple[Path, int], list[str]] = {}
    for case_id, findings in run.bad().items():
        text = f"{case_id} {'; '.join(finding.text for finding in findings)}"
        found.setdefault(place(run, case_id, {finding.kind for finding in findings}), []).append(text)
    orders = []
    for (file, line), texts in found.items():
        where = f"file={in_order(shown(file.as_posix()), name=True)},line={line},"
        orders.append(mark(f"Backstop: {counted(len(texts))} went wrong", texts, where))
    if len(orders) > MOST_MARKS:
        orders[MOST_MARKS - 1 :] = [mark("Backstop", [f"and {len(orders) - MOST_MARKS + 1} more: see the summary"])]
    return "".join(orders)
