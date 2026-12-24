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
from backstop.corpus import check_file, check_labels, check_questions, check_saved, measure, run_corpus
from backstop.engine import asked_fields, count_matches, rule_fires
from backstop.errors import BackstopError, DataLoadError
from backstop.manifest import load_manifest, load_outcomes, save_outcomes
from backstop.readers import load_rule, read_events
from backstop.report import Run, counted, junit, marks, ratio, shown, summary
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


def say(line: str) -> None:
    """Print one line of an answer. Every line that a command prints goes through here, and begins with a word or a
    bracket of Backstop's own: GitHub obeys a line that begins with ::, and a file name could begin like that."""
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
    saved.add_argument(
        "--against",
        metavar="FILE",
        help="compare with saved outcomes: exit code 1 after a step back. If the whole corpus of that time lies around "
        "FILE, its cases are compared as well",
    )
    saved.add_argument("--save", metavar="FILE", help="save the outcomes of this run")
    p_corpus.add_argument("--same-as", metavar="FILE", help="exit code 1 if FILE does not hold these very outcomes")
    p_corpus.add_argument("--summary", metavar="FILE", help="add a summary to FILE, as Markdown")
    p_corpus.add_argument("--junit", metavar="FILE", help="write the results to FILE, as JUnit XML")
    p_corpus.add_argument("--marks", metavar="FILE", help="write to FILE what GitHub is to mark in a pull request")
    p_corpus.set_defaults(func=cmd_corpus)


def cmd_corpus(args: argparse.Namespace) -> int:
    manifest = Path(args.manifest)
    # `is None`, and not `not`: with an empty name, as from an empty variable in a script, a check must not be skipped
    earlier = manifest.parent if args.against is None else Path(args.against).parent
    outcomes = manifest if args.same_as is None else Path(args.same_as)
    try:
        cases = load_manifest(manifest)
        saved = None if args.against is None else load_outcomes(args.against)
        then = earlier / manifest.name
        past = load_manifest(then) if then.is_file() and not then.samefile(manifest) else None
        committed = None if args.same_as is None else load_outcomes(args.same_as)
        if args.save is not None and Path(args.save).exists():
            load_outcomes(args.save)  # a file that is something else is refused, and not written over
        results = run_corpus(cases)
        checks = [check_labels(cases, results)]
        if saved is not None:
            checks.append(check_saved(saved, results))
        if past is not None:
            checks.append(check_questions(past, earlier, cases, manifest.parent))
    except BackstopError as e:  # whoever reads a report has to learn it as well
        write_reports(args, Run(manifest, earlier, outcomes, no_answer=str(e)))
        raise

    failed = bool(checks[0].findings)
    if committed is not None and not failed:  # as long as a label does not hold, there is nothing to save
        checks.append(check_file(committed, results, outcomes, manifest))
    run = Run(manifest, earlier, outcomes, {case.id: case for case in cases}, results, saved or {}, checks)

    for rule, found in run.by_rule().items():
        numbers = measure(found)
        counts = ", ".join(f"{outcome} {count}" for outcome, count in numbers["counts"].items())
        ratios = f"precision {ratio(numbers['precision'])}, recall {ratio(numbers['recall'])}"
        say(f"rule: {rule}, {counted(len(found))}, {counts}, {ratios}")
    for check in checks:
        for finding in check.findings:
            say(f"{finding.kind}: {finding.case_id} {finding.text}")
        say(check.verdict)
    if args.save is not None and failed:  # a state that is not as labelled is no state to remember
        say(f"not saved: the corpus is not as labelled, and {args.save} was not written")
    elif args.save is not None:
        save_outcomes(args.save, results)
        say(f"saved: the outcomes of {len(results)} cases, in {args.save}")
    write_reports(args, run)
    return 1 if run.bad() else 0


def write_reports(args: argparse.Namespace, run: Run) -> None:
    """The reports that were asked for. A summary is added to its file, because GitHub hands every step of a job one to
    add to. The other two are files of their own, and are written anew."""
    for name, mode, report in ((args.summary, "a", summary), (args.junit, "w", junit), (args.marks, "w", marks)):
        if name is None:
            continue
        try:
            with Path(name).open(mode, encoding="utf-8", newline="\n") as f:
                f.write(report(run))
        except OSError as e:
            raise DataLoadError(f"the report cannot be written to {name} ({e.strerror})") from e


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
        for line in traceback.format_exc().splitlines():
            print(f"| {shown(line)}", file=sys.stderr)  # the message of an error can hold lines from a file
        print("internal error: backstop crashed, and the question was not answered", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
