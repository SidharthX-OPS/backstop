"""The three reports of a run, and the characters in a name that would give their readers orders."""

import html
import json
import re
from pathlib import Path
from xml.etree import ElementTree

import github
import pytest
from hypothesis import given
from hypothesis import strategies as st

from backstop.cli import main
from backstop.corpus import Check, Finding
from backstop.manifest import Case, save_outcomes
from backstop.report import Run, as_code, changed_line, in_order, line_of_case, mark, marks, shown, summary

ORDER = "##[error]::error file=a,line=1::%0A%25%3A\r\n]|`<b>*_[x](http://y.example) @someone #1 www.example.com :tada:"


# ---- a text from outside stays a text ------------------------------------------------------------------------------
@given(st.text())
def test_shown_text_is_one_line_and_holds_no_order_of_the_old_kind(text):
    line = shown(text)
    assert len(line.splitlines()) <= 1 and "##[" not in line


@given(st.text())
def test_markdown_shows_a_text_letter_by_letter(text):
    code = as_code(text)
    inside = re.fullmatch(r"<code>((?:[^\W_]|[ /-]|&#64;<wbr>|&#(?!64;)\d+;)*)</code>", code)
    assert inside, code
    assert html.unescape(inside[1].replace("<wbr>", "")) == shown(text)


@given(st.lists(st.text(), min_size=1, max_size=3), st.text(min_size=1))
def test_github_reads_from_a_mark_what_was_put_into_it(texts, file):
    line = mark("a, line=1::b", texts, f"file={in_order(file, name=True)},line=7,")
    assert line.endswith("\n") and "\n" not in line[:-1] and "\r" not in line
    word, names, text = github.order(line[:-1])
    assert (word, names) == ("error", {"file": file, "line": "7", "title": "a, line=1::b"})
    assert text == "\n".join(map(shown, texts))


def test_every_character_that_gives_an_order_is_in_the_way():
    assert github.order(ORDER) and github.order(shown(ORDER)) is None
    assert not set(re.sub(r"&#\d+;(<wbr>)?", "", as_code(ORDER)[6:-7])) & set("|`<>*_[]()@#:.!&%")


# ---- the place of a mark -------------------------------------------------------------------------------------------
RULE = """\
title: A key that switches the event log off
modified: 2026-12-01
logsource:
    category: process_creation
detection:
    selection:
        Image|endswith: '\\reg.exe'
        CommandLine|contains|all:
            - ' add '
            - 'MiniNt'
    condition: selection
level: high
"""


@pytest.fixture
def two(tmp_path):
    """Compare RULE with a version of it: the line to mark."""

    def line(changed, earlier=RULE):
        (tmp_path / "now.yml").write_bytes(changed.encode())
        (tmp_path / "before.yml").write_bytes(earlier.encode())
        return changed_line(tmp_path / "now.yml", tmp_path / "before.yml")

    return line


@pytest.mark.parametrize(
    ("old", "new", "line"),
    [
        ("' add '", "'reg add'", 9),
        ("2026-12-01", "2026-12-24", 2),
        ("title: A", "title: The", 1),
        ("level: high", "level: low", 12),
        ("            - 'MiniNt'\n", "", 10),
        ("level: high\n", "", 11),
        ("title: A key that switches the event log off\n", "", 1),
        ("    condition: selection\n", "    condition: selection\n    timeframe: 5m\n", 12),
    ],
    ids=["value", "date", "title", "level", "a line less", "last line less", "first line less", "a line more"],
)
def test_the_mark_is_at_the_line_that_changed(two, old, new, line):
    assert RULE.count(old) == 1
    assert two(RULE.replace(old, new)) == line


def test_a_change_in_the_detection_counts_more_than_a_new_date(two):
    assert two(RULE.replace("2026-12-01", "2026-12-24").replace("' add '", "'reg add'")) == 9
    assert two("id: 1\n" + RULE.replace("' add '", "'reg add'")) == 10  # and a new line above moves it


def test_the_line_right_below_the_detection_belongs_to_it(two):
    assert two(RULE.replace("2026-12-01", "2026-12-24").replace("    selection:\n", "    program:\n")) == 6


def test_a_file_that_is_no_rule_is_marked_at_its_first_new_line(two):
    assert two("version: 2\ncases:\n  - id: b\n", "version: 1\ncases:\n  - id: a\n") == 1


def test_a_file_that_did_not_change_has_no_changed_line(two, tmp_path):
    assert two(RULE) is None
    assert two(RULE.replace("\n", "\r\n")) is None  # Windows ends its lines in another way
    assert two(RULE.rstrip("\n")) is None
    assert changed_line(tmp_path / "now.yml", tmp_path / "nope.yml") is None  # the file is new
    (tmp_path / "broken").write_bytes(b"\xff")
    assert changed_line(tmp_path / "now.yml", tmp_path / "broken") is None
    assert changed_line(tmp_path / "now.yml", tmp_path) is None


@pytest.mark.parametrize(
    ("line", "case_id", "found"),
    [
        ("  - id: a/b", "a/b", True),
        ("  - id: a/b-c", "a/b", False),
        ("  - id: 'a/b'", "a/b", True),
        ('  - id: "a/b"', "a/b", True),
        ("  - {id: a/b, rule: r.yml}", "a/b", True),
        ("  - {rule: r.yml, id: a/b}", "a/b", True),
        ("  - id: a/b  # why", "a/b", True),
        ("    note: x", "x", False),
        ("  - id: a.b", "a+b", False),
        ("  - id: a+b", "a+b", True),
    ],
)
def test_the_line_of_a_case_is_the_one_that_names_it(tmp_path, line, case_id, found):
    manifest = tmp_path / "manifest.yml"
    manifest.write_text(f"version: 1\ncases:\n{line}\n", encoding="utf-8")
    assert line_of_case(manifest, case_id) == (3 if found else 1)


# ---- a corpus and its three reports --------------------------------------------------------------------------------
MANIFEST = """\
version: 1
cases:
  - id: typed
    rule: whoami.yml
    log: typed.jsonl
    expect: fire
    note: whoami starts
  - id: renamed
    rule: whoami.yml
    log: renamed.jsonl
    expect: missed
    note: a copy under another name starts
  - id: quiet
    rule: whoami.yml
    log: quiet.jsonl
    expect: silent
    note: another program starts
"""
LINE = {"typed": 3, "renamed": 8, "quiet": 13}


@pytest.fixture
def corpus(tmp_path, rule_file, monkeypatch):
    """A corpus in `now`, and the same corpus as it was before in `before`. The tests run in the folder above both."""
    monkeypatch.chdir(tmp_path)
    for folder in (Path("now"), Path("before")):
        folder.mkdir()
        (folder / "whoami.yml").write_bytes(Path(rule_file).read_bytes())
        for name, line in {"typed": "whoami /all", "renamed": "wentworth /all", "quiet": "explorer"}.items():
            (folder / f"{name}.jsonl").write_text(json.dumps({"CommandLine": line}) + "\n", encoding="utf-8")
        (folder / "manifest.yml").write_text(MANIFEST, encoding="utf-8")
        save_outcomes(folder / "outcomes.json", {"typed": "TP", "renamed": "FN", "quiet": "TN"})
    return Path("now")


def edit(file, old, new):
    text = file.read_text(encoding="utf-8")
    assert text.count(old) == 1
    file.write_text(text.replace(old, new), encoding="utf-8")


def run(*words):
    """Compare `now` with `before`, as the gate does. Hands back the exit code and the three reports."""
    files = [Path(name) for name in ("summary.md", "junit.xml", "marks.txt")]
    options = [word for file in files for word in (f"--{file.stem}", str(file))]
    code = main(["corpus", "now/manifest.yml", *(words or ["--against", "before/outcomes.json"]), *options])
    return code, *(file.read_text(encoding="utf-8") for file in files)


def test_a_good_run_has_nothing_to_mark(corpus):
    code, page, tests, orders = run("--against", "before/outcomes.json", "--same-as", "now/outcomes.json")
    assert (code, orders) == (0, "")
    assert page.startswith("## Backstop: nothing got worse\n") and "What is wrong" not in page
    assert "| <code>whoami&#46;yml</code> | 1 | 1 | 0 | 1 | 1.00 | 0.50 |\n" in page
    suite = ElementTree.fromstring(tests)[0]
    assert suite.attrib == {"name": "backstop", "tests": "3", "failures": "0", "errors": "0"}
    assert [(test.get("classname"), test.get("name")) for test in suite] == [("whoami.yml", name) for name in LINE]


def test_a_rule_that_got_worse_is_marked_at_the_line_that_was_changed(corpus):
    edit(corpus / "whoami.yml", "'whoami'", "'who am i'")
    line = (corpus / "whoami.yml").read_text(encoding="utf-8").split("'who am i'")[0].count("\n") + 1
    code, page, tests, orders = run()
    assert code == 1
    where = {"file": "now/whoami.yml", "line": str(line), "title": "Backstop: 1 case went wrong"}
    assert github.orders(orders) == [("error", where, "typed should fire, and did not; was TP, and is FN")]
    assert page.startswith("## Backstop: 1 case went wrong\n")
    row = "<code>typed</code> | fire | caught (TP) | missed (FN) | should fire, and did not<br>was TP, and is FN"
    assert f"| {row} |\n" in page
    failed = [(test.get("name"), test[0].get("message")) for test in ElementTree.fromstring(tests)[0] if len(test)]
    assert failed == [("typed", "should fire, and did not; was TP, and is FN")]


def places(orders):
    return [(names["file"], int(names["line"]), text) for _, names, text in github.orders(orders)]


def test_a_label_that_was_bent_to_fit_a_broken_rule_does_not_hide_it(corpus):
    edit(corpus / "whoami.yml", "'whoami'", "'who am i'")
    edit(corpus / "manifest.yml", "expect: fire", "expect: missed")
    code, _, _, orders = run()
    [(file, _, text)] = places(orders)
    assert (code, file, text) == (1, "now/whoami.yml", "typed was TP, and is FN")


def test_what_has_to_change_in_the_manifest_is_marked_there(corpus):
    edit(corpus / "whoami.yml", "'whoami'", "'/all'")  # the rule catches the renamed one now, too
    code, _, _, orders = run()
    [(file, line, text)] = places(orders)
    assert (code, file, line) == (1, "now/manifest.yml", LINE["renamed"])
    assert text == "renamed is labelled missed, and fired. The rule catches it now: change the label to fire"


def test_a_label_that_says_the_opposite_is_marked_at_its_case_even_if_the_rule_changed_too(corpus):
    edit(corpus / "whoami.yml", "'whoami'", "'whoami '")
    edit(corpus / "manifest.yml", "expect: silent", "expect: missed")
    [(file, line, text)] = places(run()[3])
    assert (file, line) == ("now/manifest.yml", LINE["quiet"])
    assert text == "quiet was TN, and is FN. The label now says that the attack is in the log"


def test_a_case_that_is_gone_is_marked_where_it_was(corpus):
    edit(corpus / "manifest.yml", MANIFEST[MANIFEST.index("  - id: renamed") : MANIFEST.index("  - id: quiet")], "")
    (corpus / "renamed.jsonl").unlink()
    code, page, tests, orders = run()
    assert (code, places(orders)) == (1, [("now/manifest.yml", LINE["renamed"], "renamed was FN")])
    assert "| <code>renamed</code> | - | missed (FN) | - | was FN |" in page
    suite = ElementTree.fromstring(tests)[0]
    assert (suite.get("tests"), suite.get("failures")) == ("3", "1")
    assert (suite[2].get("classname"), suite[2].get("name"), suite[2][0].tag) == ("gone", "renamed", "failure")


def test_a_case_that_is_gone_is_marked_at_the_top_if_nobody_knows_where_it_was(corpus, tmp_path):
    save_outcomes(tmp_path / "outcomes.json", {"typed": "TP", "renamed": "FN", "quiet": "TN", "old": "TP"})
    assert places(run("--against", "outcomes.json")[3]) == [("now/manifest.yml", 1, "old was TP")]


def test_without_a_change_in_the_rule_the_mark_is_at_the_case(corpus):
    save_outcomes("before/outcomes.json", {"typed": "TP", "renamed": "TP", "quiet": "TN"})  # as after a new Backstop
    assert places(run()[3]) == [("now/manifest.yml", LINE["renamed"], "renamed was TP, and is FN")]


def test_a_recording_that_was_changed_is_marked_where_it_was_changed(corpus):
    with (corpus / "typed.jsonl").open("a", encoding="utf-8") as f:
        f.write('{"CommandLine": "one more"}\n')
    code, page, _, orders = run()
    assert (code, places(orders)) == (1, [("now/typed.jsonl", 2, "typed has another log than before")])
    assert "OTHER QUESTIONS&#58; 1 of 3 cases no longer ask the same rule about the same log" in page


def test_a_case_that_got_another_recording_is_marked_at_the_case(corpus):
    edit(corpus / "manifest.yml", "typed.jsonl", "other.jsonl")
    (corpus / "typed.jsonl").rename(corpus / "other.jsonl")
    assert (run()[0], run()[3]) == (0, "")  # the same recording under another name
    (corpus / "other.jsonl").write_text('{"CommandLine": "whoami"}\n', encoding="utf-8")
    assert places(run()[3]) == [("now/manifest.yml", LINE["typed"], "typed has another log than before")]


def test_outcomes_that_were_not_saved_are_marked_in_their_file(corpus, capsys):
    save_outcomes(corpus / "outcomes.json", {"typed": "FN", "quiet": "TN", "old": "TP"})
    code, page, _, orders = run("--same-as", "now/outcomes.json")
    assert code == 1
    wanted = ["old is gone, and the file says TP", "typed is TP, and the file says FN"]
    wanted += ["renamed is FN, and the file says nothing"]
    [(file, line, text)] = places(orders)
    assert (file, line, sorted(text.split("\n"))) == ("now/outcomes.json", 1, sorted(wanted))
    out = capsys.readouterr().out.splitlines()
    assert out[-1] == (
        "NOT SAVED: now/outcomes.json holds other outcomes. Save these and commit the file: "
        "backstop corpus now/manifest.yml --save now/outcomes.json"
    )
    assert "NOT SAVED" in page


def test_as_long_as_a_label_does_not_hold_there_is_nothing_to_save(corpus, capsys):
    edit(corpus / "manifest.yml", "expect: silent", "expect: fire")
    save_outcomes(corpus / "outcomes.json", {"typed": "FN"})
    assert run("--same-as", "now/outcomes.json")[0] == 1
    assert "SAVED" not in capsys.readouterr().out


def test_a_change_for_the_better_that_was_saved_is_fine(corpus, capsys):
    edit(corpus / "whoami.yml", "'whoami'", "'/all'")
    edit(corpus / "manifest.yml", "expect: missed", "expect: fire")
    save_outcomes(corpus / "outcomes.json", {"typed": "TP", "renamed": "TP", "quiet": "TN"})
    code, page, _, orders = run("--against", "before/outcomes.json", "--same-as", "now/outcomes.json")
    assert (code, orders) == (0, "") and page.startswith("## Backstop: nothing got worse")
    assert "better: renamed was FN, and is TP\n" in capsys.readouterr().out


# ---- no answer, and no room ----------------------------------------------------------------------------------------
def test_every_report_says_why_there_is_no_answer(corpus):
    (corpus / "whoami.yml").write_text("title: [\n", encoding="utf-8")
    code, page, tests, orders = run()
    assert code == 2
    assert page.startswith("## Backstop has no answer\n\n<code>case typed&#58; rule file is not valid YAML&#58; ")
    [(word, names, text)] = github.orders(orders)
    assert (word, names) == ("error", {"title": "Backstop has no answer"})
    assert text.startswith("case typed: rule file is not valid YAML: ")
    suite = ElementTree.fromstring(tests)[0]
    assert (suite.get("tests"), suite.get("errors"), suite[0][0].tag) == ("1", "1", "error")
    assert suite[0][0].get("message") == text


def test_a_summary_is_added_and_the_other_reports_are_written_anew(corpus):
    first, second = run(), run()
    assert second[1] == first[1] * 2 and second[2:] == first[2:]


@pytest.mark.parametrize("option", ["--summary", "--junit", "--marks"])
@pytest.mark.parametrize("name", ["", "no/such/folder/file"])
def test_a_report_that_cannot_be_written_is_2(corpus, capsys, option, name):
    assert main(["corpus", "now/manifest.yml", option, name]) == 2
    assert "the report cannot be written" in capsys.readouterr().err


def test_an_empty_name_does_not_switch_the_look_at_the_saved_outcomes_off(corpus, capsys):
    assert main(["corpus", "now/manifest.yml", "--same-as", ""]) == 2
    assert "file of saved outcomes cannot be read" in capsys.readouterr().err


def many(count, kind="unsaved", outcomes="o.json"):
    """A run in which something is wrong with many cases."""
    cases = {f"c{n}": Case(f"c{n}", Path("now/whoami.yml"), Path("now/typed.jsonl"), "fire", "-") for n in range(count)}
    check = Check([Finding(kind, case_id, "went wrong") for case_id in cases], "WRONG")
    return Run(Path("now/manifest.yml"), Path("now"), Path(outcomes), cases, dict.fromkeys(cases, "FN"), {}, [check])


def test_the_name_of_a_file_cannot_move_a_mark():
    [(_, names, _)] = github.orders(marks(many(1, outcomes="a,line=9::b%2C.json")))
    assert names == {"file": "a,line=9::b%2C.json", "line": "1", "title": "Backstop: 1 case went wrong"}


def test_github_gets_no_more_marks_than_it_keeps_and_the_last_one_says_so(corpus):
    names = "".join(f"  - id: c{n}\n" for n in range(11))
    (corpus / "manifest.yml").write_text(names, encoding="utf-8")
    assert [names["line"] for _, names, _ in github.orders(marks(many(10, "FN")))] == [str(n) for n in range(1, 11)]
    found = github.orders(marks(many(11, "FN")))
    assert len(found) == 10 and found[8][1]["line"] == "9"
    assert found[-1] == ("error", {"title": "Backstop"}, "and 2 more: see the summary")


def test_a_mark_names_no_more_cases_than_github_has_room_for(corpus):
    [(_, names, text)] = github.orders(marks(many(20)))
    assert text.count("\n") == 19 and "more" not in text
    [(_, names, text)] = github.orders(marks(many(21)))
    assert names["title"] == "Backstop: 21 cases went wrong"
    assert text.count("\n") == 19 and text.endswith("c18 went wrong\nand 2 more: see the summary")


def test_a_table_ends_before_github_refuses_the_summary(corpus):
    assert "more." not in summary(many(500))
    assert "\n\nAnd 1 more.\n" in summary(many(501))


# ---- all four answers agree ----------------------------------------------------------------------------------------
LABELS, OUTCOMES = st.sampled_from(["fire", "silent", "missed"]), st.sampled_from(["TP", "FN", "FP", "TN"])
NAMES = st.sampled_from(["typed", "renamed", "quiet", "old"])


@given(
    labels=st.tuples(LABELS, LABELS, LABELS),
    before=st.none() | st.dictionaries(NAMES, OUTCOMES),
    saved=st.none() | st.dictionaries(NAMES, OUTCOMES),
)
def test_the_exit_code_and_the_three_reports_never_disagree(tmp_path_factory, labels, before, saved):
    folder = tmp_path_factory.mktemp("agree")
    rule = "title: T\nlogsource: {category: test}\ndetection: {s: {CommandLine|contains: whoami}, condition: s}\n"
    (folder / "whoami.yml").write_text(rule, encoding="utf-8")
    text = MANIFEST
    for name, line, was, label in zip(LINE, ("whoami", "x", "y"), ("fire", "missed", "silent"), labels, strict=True):
        (folder / f"{name}.jsonl").write_text(json.dumps({"CommandLine": line}) + "\n", encoding="utf-8")
        text = text.replace(f"{name}.jsonl\n    expect: {was}", f"{name}.jsonl\n    expect: {label}")
    (folder / "manifest.yml").write_text(text, encoding="utf-8")
    words = []
    for option, outcomes in (("--against", before), ("--same-as", saved)):
        if outcomes is not None:
            save_outcomes(folder / f"{option}.json", outcomes)
            words += [option, str(folder / f"{option}.json")]
    files = {name: folder / name for name in ("summary", "junit", "marks")}
    for name, file in files.items():
        words += [f"--{name}", str(file)]
    code = main(["corpus", str(folder / "manifest.yml"), *words])
    page, tests, orders = (file.read_text(encoding="utf-8") for file in files.values())
    bad = code == 1
    assert code in (0, 1)
    assert ("went wrong" in page.splitlines()[0]) == bad
    assert (ElementTree.fromstring(tests)[0].get("failures") != "0") == bad
    assert bool(github.orders(orders)) == bad
