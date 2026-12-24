"""The command line. Every command ends with one of three exit codes: 0 is yes, 1 is no, 2 is "no answer"."""

import argparse
import io
import json
import logging
import sys
import traceback
from collections.abc import Callable
from pathlib import Path
from typing import Any

from backstop import __version__
from backstop.corpus import as_labelled, diff_runs, measure, run_corpus
from backstop.engine import asked_fields, count_matches, rule_fires
from backstop.errors import BackstopError, DataLoadError
from backstop.manifest import Case, load_manifest, load_outcomes, save_outcomes
from backstop.readers import has_control, load_rule, read_events
from backstop.seed import cut, pick, private_names

log = logging.getLogger(__name__)  # its name is "backstop.cli"

Configure = Callable[[Any], None]  # a function that adds one command to the parser
SUBCOMMANDS: list[Configure] = []


def register_subcommand(configure: Configure) -> Configure:
    """Put a function on the list of commands. Written as @register_subcommand above the function."""
    SUBCOMMANDS.append(configure)
    return configure


def configure_logging(verbose: bool) -> None:
    """Set logging up for the whole program. Only main calls this."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr, force=True)


def shown(text: str) -> str:
    """Text for a terminal. Every control character is written out, as \\n for a line break and \\x1b for an escape.
    So whatever a file or a name put into the text, it stays one line, and it gives the terminal no orders."""
    return "".join(char.encode("unicode_escape").decode("ascii") if has_control(char) else char for char in text)


def say(line: str) -> None:
    """Print one line of an answer. Every line that a command prints goes through here."""
    print(shown(line))


class WholeWords(argparse.ArgumentParser):
    """A parser that takes an option only when it is written out. argparse alone accepts --verb for --verbose."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs["allow_abbrev"] = False
        super().__init__(*args, **kwargs)


def build_parser() -> argparse.ArgumentParser:
    parser = WholeWords(prog="backstop", description="Test detection rules against recorded logs.")
    parser.add_argument("--version", action="version", version=f"backstop {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="say on stderr what the tool is doing")
    sub = parser.add_subparsers(dest="command", required=True)
    for configure in SUBCOMMANDS:  # every registered command adds itself
        configure(sub)
    return parser


# ---- the commands --------------------------------------------------------------------------------------------------
@register_subcommand
def _add_test(sub: Any) -> None:
    p_test = sub.add_parser("test", help="does a rule fire on a log?")
    p_test.add_argument("rule", help="path to a Sigma rule")
    p_test.add_argument("log", help="path to a log")
    p_test.set_defaults(func=cmd_test)


def cmd_test(args: argparse.Namespace) -> int:
    rule = load_rule(args.rule)
    if rule_fires(rule, read_events(args.log)):
        say(f"FIRED: rule '{rule.title}' fired on {args.log}")
        return 0
    say(f"NO FIRE: rule '{rule.title}' did not fire on {args.log}")
    return 1


@register_subcommand
def _add_count(sub: Any) -> None:
    p_count = sub.add_parser("count", help="how many events of a log satisfy a rule?")
    p_count.add_argument("rule", help="path to a Sigma rule")
    p_count.add_argument("log", help="path to a log")
    p_count.add_argument("--max-alerts", type=int, metavar="N", help="the budget: exit code 1 if more than N events do")
    p_count.add_argument("--show", action="store_true", help="print the number of each of them, and what the rule saw")
    p_count.set_defaults(func=cmd_count)


def cmd_count(args: argparse.Namespace) -> int:
    rule = load_rule(args.rule)
    fields = asked_fields(rule)
    matches: list[str] = []

    def remember(number: int, event: dict[str, Any]) -> None:
        matches.append(f"event {number}: " + ", ".join(f"{name}={event[name]}" for name in fields if name in event))

    matched, total = count_matches(rule, read_events(args.log), remember if args.show else None)
    for line in matches:  # printed when the whole log was read, and not before
        say(line)
    counted = f"rule '{rule.title}' matched {matched} of {total} events in {args.log}"
    if args.max_alerts is None:  # no budget was given: this is a report, and not a check
        say(f"COUNT: {counted}")
        return 0
    if total == 0:
        raise DataLoadError(f"{args.log} holds no event that the rule asks about: a budget needs something to check")
    if matched <= args.max_alerts:
        say(f"WITHIN BUDGET: {counted} (budget {args.max_alerts})")
        return 0
    say(f"OVER BUDGET: {counted} (budget {args.max_alerts})")
    return 1


@register_subcommand
def _add_corpus(sub: Any) -> None:
    p_corpus = sub.add_parser("corpus", help="does every rule of a corpus do what the labels say?")
    p_corpus.add_argument("manifest", help="path to the manifest of a corpus")
    saved = p_corpus.add_mutually_exclusive_group()  # one of the two, or neither
    saved.add_argument("--against", metavar="FILE", help="compare with saved outcomes: exit code 1 after a step back")
    saved.add_argument("--save", metavar="FILE", help="save the outcomes of this run")
    p_corpus.set_defaults(func=cmd_corpus)


def cmd_corpus(args: argparse.Namespace) -> int:
    cases = load_manifest(args.manifest)
    # `is None`, and not `not`: with an empty name, as from an empty variable in a script, the check must not be skipped
    saved = None if args.against is None else load_outcomes(args.against)
    if args.save is not None and Path(args.save).exists():
        load_outcomes(args.save)  # a file that is something else is refused, and not written over
    results = run_corpus(cases)
    failed = say_failures(cases, results)
    say_numbers(cases, results, Path(args.manifest).parent)
    if failed:
        say(f"NOT AS LABELLED: {failed} of {len(cases)} cases did not do what their labels say")
    else:
        say(f"AS LABELLED: {len(cases)} of {len(cases)} cases did what their labels say")
    back = say_changes(saved, results, args.against) if saved is not None else 0
    if args.save is not None and failed:  # a state that is not as labelled is no state to remember
        say(f"not saved: the corpus is not as labelled, and {args.save} was not written")
    elif args.save is not None:
        save_outcomes(args.save, results)
        say(f"saved: the outcomes of {len(results)} cases, in {args.save}")
    return 1 if failed or back else 0


def say_failures(cases: list[Case], results: dict[str, str]) -> int:
    """One line for every case that did not do what its label says. Returns how many there are."""
    failed = [case for case in cases if not as_labelled(case.expect, results[case.id])]
    for case in failed:
        did = "fired" if results[case.id] in ("TP", "FP") else "did not fire"
        hint = ". It catches this now: change the label to fire" if case.expect == "missed" else ""
        say(f"{results[case.id]}  {case.id}: labelled {case.expect}, and the rule {did}{hint}")
    return len(failed)


def ratio(value: float | None) -> str:
    """A ratio as text. n/a means that there is none, because nothing is below the line."""
    return "n/a" if value is None else f"{value:.2f}"


def say_numbers(cases: list[Case], results: dict[str, str], folder: Path) -> None:
    """One line of numbers for every rule."""
    for rule in sorted({case.rule for case in cases}):
        own = [results[case.id] for case in cases if case.rule == rule]
        numbers = measure(own)
        counts = ", ".join(f"{name} {count}" for name, count in numbers["counts"].items())
        ratios = f"precision {ratio(numbers['precision'])}, recall {ratio(numbers['recall'])}"
        say(f"{rule.relative_to(folder).as_posix()}: {len(own)} cases, {counts}, {ratios}")


def say_changes(saved: dict[str, str], results: dict[str, str], name: str) -> int:
    """What changed since the outcomes were saved in the file `name`. Returns the number of steps back."""
    changes = diff_runs(saved, results)
    for kind, changed in changes.items():
        for case_id, before, now in changed:
            if kind == "gone":
                say(f"gone: {case_id} was {before}")
            elif kind == "new":
                say(f"new: {case_id} is {now}")
            elif kind == "relabelled":
                claim = "the attack is in the log" if now in ("TP", "FN") else "the attack is not in the log"
                say(f"relabelled: {case_id} was {before}, and is {now}. The label now says that {claim}")
            else:
                say(f"{kind}: {case_id} was {before}, and is {now}")
    back = len(changes["worse"]) + len(changes["relabelled"]) + len(changes["gone"])
    if any(changes.values()):
        counted = ", ".join(f"{len(changed)} {kind}" for kind, changed in changes.items())
        say(f"{'WORSE THAN SAVED' if back else 'CHANGED'}: {counted}, compared with {name}")
    else:
        say(f"UNCHANGED: every case has the outcome that is saved in {name}")
    return back


@register_subcommand
def _add_seed(sub: Any) -> None:
    p_seed = sub.add_parser("seed", help="cut the events of one case out of a recording, without private names")
    p_seed.add_argument("log", help="path to a recording")
    p_seed.add_argument("numbers", type=int, nargs="+", metavar="NUMBER", help="an event to keep. The first is 1")
    p_seed.add_argument("output", help="the file to write, with the ending .jsonl. It must not exist yet")
    p_seed.add_argument("--also", action="append", default=[], metavar="FIELD", help="keep this field as well")
    p_seed.set_defaults(func=cmd_seed)


def cmd_seed(args: argparse.Namespace) -> int:
    output = Path(args.output)
    if output.suffix.lower() != ".jsonl":
        raise DataLoadError(f"a case is written as lines of JSON: the output must end in .jsonl, not {output.suffix!r}")
    names = private_names()
    events = pick(read_events(args.log), args.numbers)
    for field in args.also:
        if not any(field in event for event in events):
            raise DataLoadError(f"none of these events has a field {field!r}")
    lines, replaced = [], []
    for number, event in zip(args.numbers, events, strict=True):
        kept, changed = cut(event, names, args.also)
        line = json.dumps(kept, ensure_ascii=False)  # half a letter fits into no file. JSON writes it as \ud800
        lines.append(line.encode("utf-8", "backslashreplace").decode("utf-8"))
        if changed:
            replaced.append(f"a name was replaced in event {number}: {', '.join(changed)}")
    try:
        with output.open("x", encoding="utf-8", newline="\n") as f:  # x: a file that is there already is not touched
            f.writelines(line + "\n" for line in lines)
    except FileExistsError as e:
        raise DataLoadError(f"{output} exists already, and a case is never overwritten") from e
    except OSError as e:  # a folder that is not there
        raise DataLoadError(f"the case cannot be written to {output} ({e.strerror})") from e
    for line in lines + replaced:  # you are about to publish this: read it
        say(line)
    say(f"SEEDED: {len(lines)} events, written to {output}")
    return 0


# ---- the start -----------------------------------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    if isinstance(sys.stdout, io.TextIOWrapper):  # on Windows, a file or a pipe does not take every letter
        sys.stdout.reconfigure(errors="backslashreplace")  # such a letter is written out, as \u0936, and is no crash
    args = build_parser().parse_args(argv)
    configure_logging(args.verbose)
    log.debug("backstop %s, command: %s", __version__, args.command)
    try:
        code: int = args.func(args)
        return code
    except BackstopError as e:  # the one place where "no answer" becomes exit code 2
        print(f"error: {shown(str(e))}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:  # somebody pressed Ctrl+C. Python ends with a code of its own for that
        raise
    except BaseException:  # a bug, here or in a library. Python would end with 1, and 1 means "no"
        traceback.print_exc()
        print("internal error: backstop crashed, and the question was not answered", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
