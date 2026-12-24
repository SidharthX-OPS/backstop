"""The command line. Every command ends with one of three exit codes: 0 is yes, 1 is no, 2 is "no answer"."""

import argparse
import logging
import sys
import traceback
from collections.abc import Callable
from typing import Any

from backstop import __version__
from backstop.engine import count_matches, rule_fires
from backstop.errors import BackstopError, DataLoadError
from backstop.readers import has_control, load_rule, read_events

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
    p_count.set_defaults(func=cmd_count)


def cmd_count(args: argparse.Namespace) -> int:
    rule = load_rule(args.rule)
    matched, total = count_matches(rule, read_events(args.log))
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


# ---- the start -----------------------------------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(args.verbose)
    log.debug("backstop %s, command: %s", __version__, args.command)
    try:
        code: int = args.func(args)
        return code
    except BackstopError as e:  # the one place where "no answer" becomes exit code 2
        print(f"error: {shown(str(e))}", file=sys.stderr)
        return 2
    except Exception:  # a bug in Backstop itself. Python would end with 1, and 1 means "no"
        traceback.print_exc()
        print("internal error: backstop crashed, and the question was not answered", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
