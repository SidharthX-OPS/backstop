"""The corpus of this repository: every case is a test, and every log names the public recording that it comes from."""

import json
import re
from pathlib import Path

import pytest

from backstop.corpus import as_labelled, run_case, run_corpus
from backstop.manifest import load_manifest, load_outcomes
from backstop.readers import load_rule, load_yaml

CORPUS = Path(__file__).parent.parent / "corpus"
CASES = load_manifest(CORPUS / "manifest.yml")
SOURCES = load_yaml((CORPUS / "sources.yml").read_text(encoding="utf-8"))["logs"]


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.id)
def test_a_rule_does_what_the_label_of_its_case_says(case):
    outcome = run_case(case)
    assert as_labelled(case.expect, outcome), f"labelled {case.expect}, and the outcome is {outcome}"


def test_the_saved_outcomes_are_current():
    """An outcome that changes has to be saved, so that the change is a line in a diff."""
    assert load_outcomes(CORPUS / "outcomes.json") == run_corpus(CASES), (
        "run: backstop corpus corpus/manifest.yml --against corpus/outcomes.json"
    )


def test_every_rule_has_a_case_in_which_it_must_fire_and_one_in_which_it_must_not():
    for rule in (CORPUS / "rules").glob("*.yml"):
        labels = {case.expect for case in CASES if case.rule == rule}
        assert {"fire", "silent"} <= labels, f"{rule.name} has only cases labelled {labels}"


def test_the_id_of_a_case_begins_with_the_name_of_its_rule():
    assert [case.id for case in CASES if case.id.split("/")[0] != case.rule.stem] == []


def test_the_rules_have_an_id_a_reason_and_a_technique():
    rules = [load_rule(file) for file in sorted((CORPUS / "rules").glob("*.yml"))]
    assert len({rule.id for rule in rules if rule.id}) == len(rules) == 4
    assert all(rule.description and rule.references and rule.falsepositives for rule in rules)
    assert all(any(re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", str(tag)) for tag in rule.tags) for rule in rules)


# ---- where the logs come from --------------------------------------------------------------------------------------
def test_every_log_names_its_recording_and_no_recording_is_named_for_nothing():
    named = [source["log"] for source in SOURCES]
    assert len(named) == len(set(named))
    assert sorted(named) == sorted(log.relative_to(CORPUS).as_posix() for log in (CORPUS / "logs").iterdir())


@pytest.mark.parametrize("source", SOURCES, ids=lambda source: source["log"])
def test_a_log_holds_the_events_that_were_taken_from_its_recording(source):
    lines = (CORPUS / source["log"]).read_bytes().decode("utf-8").split("\n")
    assert lines.pop() == "" and "\r" not in "".join(lines)  # every line ends in the same way, on every system
    assert len([json.loads(line) for line in lines]) == len(source["events"])
    assert re.fullmatch(r"[0-9a-f]{64}", source["sha256"])


def test_every_recording_has_an_address_that_cannot_change_and_a_licence_that_is_here():
    licences = {
        r"https://raw\.githubusercontent\.com/OTRF/Security-Datasets/[0-9a-f]{40}/\S+": "Security-Datasets.txt",
        r"https://github\.com/NextronSystems/evtx-baseline/releases/download/v0\.8\.5/\S+": "evtx-baseline.txt",
    }
    for source in SOURCES:
        [licence] = [file for address, file in licences.items() if re.fullmatch(address, source["url"])]
        assert (CORPUS / "licences" / licence).stat().st_size > 1000
