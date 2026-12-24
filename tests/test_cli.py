"""The command line: exit codes, what goes to which stream, and what a hostile text can do to the output."""

import logging

import pytest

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
