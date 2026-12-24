"""The two files of a corpus: the manifest, which lists its cases, and the saved outcomes of a run.

A manifest decides what Backstop checks. So every way in which it can be wrong is refused, by the number and the id of
the case. Nothing is passed over: a case that is quietly left out would be a check that nobody misses.
"""

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from backstop.errors import DataLoadError
from backstop.limits import Limits
from backstop.readers import READERS, has_control, load_json, load_yaml, whole_text, yaml_reason

VERSION = 1  # of the format of both files
KEYS = ("id", "rule", "log", "expect", "note")  # what a case says: all of them, and nothing else
LABELS = ("fire", "silent", "missed")  # missed: the attack is in the log, and the rule is known not to catch it
OUTCOMES = ("TP", "FN", "FP", "TN")


@dataclass(frozen=True)
class Case:
    id: str  # the name of the case. It stays the same, whatever happens to the label
    rule: Path
    log: Path
    expect: str  # the label
    note: str  # the reason for the label


def parsed(p: Path, what: str, parse: Callable[[str], Any], limits: Limits) -> Any:
    """The data in one of the two files. `what` is the name of the file in an error."""
    try:
        return parse(whole_text(p, limits))
    except FileNotFoundError as e:
        raise DataLoadError(f"{what} not found: {p}") from e
    except OSError as e:  # a folder, or a file that may not be read
        raise DataLoadError(f"{what} cannot be read: {p} ({e.strerror})") from e
    except yaml.YAMLError as e:
        raise DataLoadError(f"{what} is not valid YAML: {p} ({yaml_reason(e)})") from e
    except ValueError as e:  # not UTF-8, not JSON, a key that is written twice, nested too deep
        raise DataLoadError(f"{what} cannot be read: {p} ({e})") from e


def is_version(found: object) -> bool:
    """Is this the version that this Backstop reads? For Python True == 1 and 1.0 == 1, and neither is the number 1."""
    return type(found) is int and found == VERSION


# ---- the manifest --------------------------------------------------------------------------------------------------
def inside(base: Path, text: str, what: str) -> Path:
    """A path of the manifest -> the file it names. It has to lie below the folder of the manifest."""
    if "\\" in text:
        raise DataLoadError(f"{what} is written with a backslash. In a manifest, write / on every system: {text!r}")
    if text.startswith("/") or Path(text).is_absolute() or ".." in Path(text).parts:
        raise DataLoadError(f"{what} must lie below the folder of the manifest: {text!r}")
    found = base / text
    try:
        there = found.is_file()
    except OSError:  # a name that this system does not allow, such as one of a thousand letters
        there = False
    if not there:
        raise DataLoadError(f"{what} is not a file: {found}")
    if not found.resolve().is_relative_to(base.resolve()):  # a link in the folder can point to a file anywhere else
        raise DataLoadError(f"{what} leads out of the folder of the manifest, through a link: {text!r}")
    return found


def load_case(entry: Any, where: str, base: Path) -> Case:
    """One entry of the list of cases -> a Case."""
    if not isinstance(entry, dict):
        raise DataLoadError(f"{where} is not a case: a case has {', '.join(KEYS)}")
    if isinstance(entry.get("id"), str) and entry["id"] and not has_control(entry["id"]):
        where += f" ({entry['id']})"
    for key in entry:
        if key not in KEYS:
            raise DataLoadError(f"{where} has a key that a case does not have: {key!r}")
    for key in KEYS:
        if key not in entry:
            raise DataLoadError(f"{where} has no {key}")
        if not isinstance(entry[key], str) or not entry[key].strip():
            raise DataLoadError(f"{where}: {key} must be text, and not empty. Found {entry[key]!r}")
        if has_control(entry[key]):  # an id is printed: with a line break in it, it could forge a line of the answer
            raise DataLoadError(f"{where}: {key} holds a control character: {entry[key]!r}")
    if entry["expect"] not in LABELS:
        raise DataLoadError(f"{where}: expect must be fire, silent or missed, not {entry['expect']!r}")
    rule, log = (inside(base, entry[key], f"{where}: {key}") for key in ("rule", "log"))
    return Case(id=entry["id"], rule=rule, log=log, expect=entry["expect"], note=entry["note"])


def load_manifest(path: str | Path, limits: Limits = Limits()) -> list[Case]:
    """The cases of a corpus."""
    p = Path(path)
    raw = parsed(p, "manifest", load_yaml, limits)
    if not isinstance(raw, dict) or not is_version(raw.get("version")):
        raise DataLoadError(f"{p} is not a manifest that this Backstop reads: it must say `version: {VERSION}`")
    entries = raw.get("cases")
    if set(raw) != {"version", "cases"} or not isinstance(entries, list) or not entries:
        raise DataLoadError(f"{p}: besides its version, a manifest has a list of cases, and nothing else")
    cases: list[Case] = []
    ids: set[str] = set()
    asked: dict[tuple[Path, Path], str] = {}  # (rule, log) -> the case that asks about them
    for number, entry in enumerate(entries, start=1):
        case = load_case(entry, f"{p}: case {number}", p.parent)
        question = (case.rule, case.log)
        if case.id in ids:
            raise DataLoadError(f"{p}: case {number} ({case.id}): an earlier case has this id as well")
        if question in asked:  # it would count twice
            raise DataLoadError(f"{p}: case {number} ({case.id}) asks the same question as {asked[question]}")
        ids.add(case.id)
        asked[question] = case.id
        cases.append(case)
    named = {case.log for case in cases}
    for found in sorted(p.parent.rglob("*")):
        if found.suffix.lower() in READERS and found not in named:
            raise DataLoadError(f"{p}: {found} is a log in the corpus, and no case names it")
    return cases


# ---- the saved outcomes --------------------------------------------------------------------------------------------
def save_outcomes(path: str | Path, results: dict[str, str]) -> None:
    """Write what every case did: id -> outcome. Sorted, one case on a line, so that a change is one line of a diff."""
    text = json.dumps({"version": VERSION, "outcomes": results}, indent=2, sort_keys=True)
    try:
        Path(path).write_text(text + "\n", encoding="utf-8", newline="\n")
    except OSError as e:  # a folder that is not there, or a folder in the place of the file
        raise DataLoadError(f"the outcomes cannot be written to {path} ({e.strerror})") from e


def load_outcomes(path: str | Path, limits: Limits = Limits()) -> dict[str, str]:
    """Read what save_outcomes wrote."""
    p = Path(path)
    raw = parsed(p, "file of saved outcomes", load_json, limits)
    outcomes = raw.get("outcomes") if isinstance(raw, dict) else None
    if not isinstance(raw, dict) or not is_version(raw.get("version")) or not isinstance(outcomes, dict):
        raise DataLoadError(f"{p} is not a file of saved outcomes of version {VERSION}")
    for case_id, outcome in outcomes.items():
        if has_control(case_id):
            raise DataLoadError(f"{p}: an id holds a control character: {case_id!r}")
        if outcome not in OUTCOMES:
            raise DataLoadError(f"{p}: the outcome of {case_id} must be one of TP, FN, FP, TN, not {outcome!r}")
    return outcomes
