"""The command line: exit codes, what goes to which stream, and what a hostile text can do to the output."""

import json
import logging
import os
import subprocess
import sys

import pytest
from conftest import WHOAMI_RULE

from backstop import __version__, cli
from backstop.cli import main, say, shown
from backstop.errors import DataLoadError


@pytest.fixture
def ask(monkeypatch):
    """Give the tool one command, `ask`, that does what the test says. Hands back a function that runs it."""

    def run(action, *words):
        def configure(sub):
            sub.add_parser("ask").set_defaults(func=lambda args: action())

        monkeypatch.setattr(cli, "SUBCOMMANDS", [configure])
        return main([*words, "ask"])

    return run


def refuse(error):
    raise error


# ---- exit codes ----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("code", [0, 1])
def test_yes_is_0_and_no_is_1(ask, code):
    assert ask(lambda: code) == code


def test_no_answer_is_2_and_the_reason_goes_to_stderr(ask, capsys):
    assert ask(lambda: refuse(DataLoadError("log not found: e.jsonl"))) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == "error: log not found: e.jsonl\n"


def test_a_crash_is_never_reported_as_no(ask, capsys):
    assert ask(lambda: refuse(RuntimeError("a bug in the engine"))) == 2  # Python alone would end with 1
    err = capsys.readouterr().err
    assert "RuntimeError: a bug in the engine" in err and "internal error" in err


def test_ctrl_c_stops_the_program_and_is_no_answer(ask):
    with pytest.raises(KeyboardInterrupt):  # Python then ends with a code of its own, which is neither 0 nor 1
        ask(lambda: refuse(KeyboardInterrupt()))


def test_a_call_without_a_command_is_2(capsys):
    with pytest.raises(SystemExit) as stopped:
        main([])
    assert stopped.value.code == 2


def test_the_version_is_printed(capsys):
    with pytest.raises(SystemExit) as stopped:
        main(["--version"])
    assert stopped.value.code == 0
    assert capsys.readouterr().out == f"backstop {__version__}\n"


# ---- what goes where -----------------------------------------------------------------------------------------------
def test_the_tool_is_quiet_by_default(ask, capsys):
    ask(lambda: 0)
    assert capsys.readouterr().err == ""


def test_verbose_says_on_stderr_what_the_tool_is_doing(ask, capsys):
    ask(lambda: 0, "--verbose")
    captured = capsys.readouterr()
    assert captured.out == "" and "DEBUG backstop.cli: " in captured.err


def test_the_tool_sets_up_logging_and_a_library_call_does_not(rule_file):
    from backstop.readers import load_rule

    before = logging.getLogger().handlers[:]
    load_rule(rule_file)
    assert logging.getLogger().handlers == before


def test_an_option_must_be_written_out(ask, capsys):
    with pytest.raises(SystemExit) as stopped:
        ask(lambda: 0, "--verb")
    assert stopped.value.code == 2
    assert "unrecognized arguments: --verb" in capsys.readouterr().err


# ---- what a text from a file can do to the output ------------------------------------------------------------------
@pytest.mark.parametrize(
    ("text", "printed"),
    [
        ("whoami/01-typed", "whoami/01-typed"),
        ("one\nNO FIRE: two", "one\\nNO FIRE: two"),  # a line break is written out, and breaks no line
        ("\x1b[2K\rFIRED", "\\x1b[2K\\rFIRED"),  # an escape gives the terminal no order
        ("a\tb\x00c\x7fd\x9be", "a\\tb\\x00c\\x7fd\\x9be"),
        ("caf\u00e9 \u0936\u0941\u0930\u0942", "caf\u00e9 \u0936\u0941\u0930\u0942"),  # letters stay as they are
    ],
)
def test_shown_writes_every_control_character_out(text, printed):
    assert shown(text) == printed


def test_say_prints_one_line_whatever_the_text_holds(capsys):
    say("FIRED: rule 'x\nNO FIRE: rule 'y' fired on e.jsonl")
    assert capsys.readouterr().out == "FIRED: rule 'x\\nNO FIRE: rule 'y' fired on e.jsonl\n"


def test_a_refusal_is_one_line_whatever_the_text_holds(ask, capsys):
    ask(lambda: refuse(DataLoadError("log not found: x\nFIRED: rule 'y'")))
    assert capsys.readouterr().err == "error: log not found: x\\nFIRED: rule 'y'\n"


def test_a_letter_that_the_output_does_not_take_is_written_out_and_is_no_crash(rule_file, log_of):
    rule_file.write_text(WHOAMI_RULE.replace("Whoami Execution", "\u0936 caf\u00e9"), encoding="utf-8")
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}  # what Windows uses for a file, a pipe and a build log
    command = [sys.executable, "-m", "backstop.cli", "test", str(rule_file), str(log_of("whoami"))]
    done = subprocess.run(command, env=env, capture_output=True)
    assert done.returncode == 0 and done.stdout.startswith(b"FIRED: rule '\\u0936 caf\xe9' fired on ")


# ---- backstop test and backstop count ------------------------------------------------------------------------------
@pytest.fixture
def log_of(tmp_path):
    """Hand a test a function that writes a log with one event for each command line."""

    def write(*command_lines):
        p = tmp_path / "e.jsonl"
        p.write_text("".join(json.dumps({"CommandLine": line}) + "\n" for line in command_lines), encoding="utf-8")
        return p

    return write


def test_a_rule_that_fires_is_0(rule_file, log_of, capsys):
    log = log_of("explorer.exe", "whoami /all")
    assert main(["test", str(rule_file), str(log)]) == 0
    assert capsys.readouterr().out == f"FIRED: rule 'Whoami Execution' fired on {log}\n"


def test_a_rule_that_does_not_fire_is_1(rule_file, log_of, capsys):
    log = log_of("explorer.exe")
    assert main(["test", str(rule_file), str(log)]) == 1
    assert capsys.readouterr().out == f"NO FIRE: rule 'Whoami Execution' did not fire on {log}\n"


@pytest.mark.parametrize("command", ["test", "count"])
@pytest.mark.parametrize(("rule", "log"), [("nope.yml", "e.jsonl"), ("whoami.yml", "nope.jsonl"), (".", "e.jsonl")])
def test_a_file_that_cannot_be_read_is_2(rule_file, log_of, tmp_path, command, rule, log, capsys):
    log_of("whoami")
    assert main([command, str(tmp_path / rule), str(tmp_path / log)]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err.startswith("error: ") and captured.err.count("\n") == 1


def test_a_rule_cannot_be_tested_on_an_empty_log(rule_file, log_of, capsys):
    assert main(["test", str(rule_file), str(log_of())]) == 2  # not 1: silence about nothing is not an answer
    assert "no event that the rule asks about" in capsys.readouterr().err


def test_a_refused_rule_never_opens_the_log(tmp_path, log_of, capsys):
    rule = tmp_path / "broken.yml"
    rule.write_text(WHOAMI_RULE.replace("condition: selection", "condition: 1 of typo"), encoding="utf-8")
    assert main(["-v", "test", str(rule), str(log_of("whoami"))]) == 2
    err = capsys.readouterr().err
    assert "rule loaded: " in err and "reading events" not in err


def test_count_says_how_many_events_satisfy_the_rule(rule_file, log_of, capsys):
    log = log_of("whoami", "explorer.exe", "whoami /all")
    assert main(["count", str(rule_file), str(log)]) == 0
    assert capsys.readouterr().out == f"COUNT: rule 'Whoami Execution' matched 2 of 3 events in {log}\n"


@pytest.mark.parametrize(("budget", "code", "word"), [("2", 0, "WITHIN BUDGET"), ("1", 1, "OVER BUDGET")])
def test_count_with_a_budget_is_a_check(rule_file, log_of, capsys, budget, code, word):
    log = log_of("whoami", "explorer.exe", "whoami /all")
    assert main(["count", str(rule_file), str(log), "--max-alerts", budget]) == code
    out = capsys.readouterr().out
    assert out == f"{word}: rule 'Whoami Execution' matched 2 of 3 events in {log} (budget {budget})\n"


def test_a_budget_needs_something_to_check(rule_file, log_of, capsys):
    empty = log_of()
    assert main(["count", str(rule_file), str(empty)]) == 0  # a count of nothing is still a fact
    assert main(["count", str(rule_file), str(empty), "--max-alerts", "0"]) == 2
    assert "a budget needs something to check" in capsys.readouterr().err
