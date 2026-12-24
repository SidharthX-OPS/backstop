"""Hold Backstop against the recorded logs of the public Sigma rules.

usage: python tools/referee.py FOLDER

FOLDER is a copy of the repository SigmaHQ/sigma. Next to many of its rules, that project keeps a log that Windows
wrote, and a file info.yml that says how many events of the log the rule must match. Three questions are asked:

1. Does Backstop sort events into the same kinds as SigmaHQ does?
2. Does every such rule match as many events of its own log as SigmaHQ says?
3. Does every public rule give the same answer as pySigma's own matcher, on every recorded event of its kind?

One wrong answer to any of them is exit code 1. A rule that the engine refuses gives no answer, and is counted.
"""

import re
import sys
from collections import Counter
from pathlib import Path

from sigma.matching.compiler import MatchCompiler

from backstop.engine import count_matches
from backstop.errors import BackstopError, UnsupportedRuleError
from backstop.logsource import CATEGORIES, OTHER_TYPES, SERVICES, belongs
from backstop.matcher import evaluate, normalize, parse_condition
from backstop.readers import load_rule, load_yaml, read_events
from backstop.regex import POLICY

# SigmaHQ names no real channel for these two. In Windows they are called .../Admin, for example. No public rule asks
LEFT_OUT = {"hyper-v-worker", "kernel-event-tracing"}


def same_kinds(sigma: Path) -> int:
    """The first question. Returns the number of categories and services on which the lists differ."""
    services: dict[str, set[str]] = {}
    categories: dict[str, set[tuple[str, int]]] = {}
    types: dict[str, set[str]] = {}
    entries = load_yaml((sigma / "tests/thor.yml").read_text(encoding="utf-8"))["logsources"].values()
    entries = [entry for entry in entries if entry.get("product") == "windows"]
    for entry in entries:
        if "sources" in entry and entry["service"] not in LEFT_OUT:
            services[entry["service"]] = {name.removeprefix("WinEventLog:").lower() for name in entry["sources"]}
    for entry in entries:
        if "category" in entry:
            when = entry["conditions"]
            kinds = {(channel, when["EventID"]) for channel in services[entry["rewrite"]["service"]]}
            categories.setdefault(entry["category"], set()).update(kinds)
            if "EventType" in when:
                types.setdefault(entry["category"], set()).add(when["EventType"].lower())
    others = {name: set().union(*types.values()) - own for name, own in types.items()}
    differ = 0
    for mine, theirs in ((SERVICES, services), (CATEGORIES, categories), (OTHER_TYPES, others)):
        for name in sorted(mine.keys() | theirs.keys()):
            if mine.get(name) != theirs.get(name):
                differ += 1
                print(f"  {name}: Backstop says {mine.get(name)}, and SigmaHQ {theirs.get(name)}")
    print(f"{len(categories)} categories and {len(services)} services: {differ} differences")
    return differ + (not categories or not services)


def own_logs(sigma: Path, rules: dict[str, Path]) -> int:
    """The second question. Returns the number of wrong answers."""
    tally: Counter[str] = Counter()
    for info_file in sorted((sigma / "regression_data").rglob("info.yml")):
        info = load_yaml(info_file.read_text(encoding="utf-8"))
        rule_file = rules[info["rule_metadata"][0]["id"]]
        for test in info.get("regression_tests_info", []):
            if test["type"] != "evtx":
                continue
            try:
                matched, total = count_matches(load_rule(rule_file), read_events(sigma / test["path"]))
            except UnsupportedRuleError:
                tally["refused"] += 1
                continue
            except BackstopError as e:  # the rule is supported, and still there is no answer
                tally["wrong"] += 1
                print(f"  {rule_file.name}: {e}")
                continue
            expected = test.get("match_count")  # without a number, SigmaHQ asks for at least one
            if matched == expected or (expected is None and matched >= 1):
                tally["right"] += 1
            else:
                tally["wrong"] += 1
                print(f"  {rule_file.name}: SigmaHQ expects {expected}, and Backstop matches {matched} of {total}")
    print(f"{tally.total()} recorded logs: {tally['right']} right, {tally['wrong']} wrong, {tally['refused']} refused")
    return tally["wrong"] + (tally["right"] == 0)  # a run that checked nothing is no success


def every_event(sigma: Path, rules: dict[str, Path]) -> int:
    """The third question. Returns the number of answers on which the two matchers differ."""
    logs = sorted((sigma / "regression_data").rglob("*.evtx"))
    events = [event for log in logs for event in read_events(log)]
    asked = differ = fired = 0
    for rule_file in rules.values():
        try:
            rule = load_rule(rule_file)
            selections, condition = normalize(rule)
        except BackstopError:
            continue
        tree = parse_condition(condition)
        theirs = MatchCompiler(policy=POLICY).compile_rule(rule)
        for event in events:
            if belongs(rule.logsource, event):
                asked += 1
                mine = evaluate(tree, event, selections)
                fired += mine
                if mine != theirs(event, None):
                    differ += 1
                    print(f"  {rule_file.name}: Backstop says {mine} about {str(event)[:200]}")
    print(f"{asked:,} pairs of a public rule and a recorded event: {fired:,} matches, {differ} different answers")
    return differ + (asked == 0)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    sigma = Path(sys.argv[1])
    rules = {}  # the id of a rule -> its file
    for rule_file in sorted(sigma.glob("rules*/**/*.yml")):
        found = re.search(r"^id: (\S+)", rule_file.read_text(encoding="utf-8"), re.M)
        if found:
            rules[found.group(1)] = rule_file
    wrong = [same_kinds(sigma), own_logs(sigma, rules), every_event(sigma, rules)]
    return 1 if any(wrong) else 0


if __name__ == "__main__":
    sys.exit(main())
