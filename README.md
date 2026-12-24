# Backstop

Tests for [Sigma](https://sigmahq.io) detection rules.

`sigma match` tells you which rules fired on a log. Backstop is for the next question: is that what should have happened? You keep labelled cases (a rule, a recorded log, and what the rule should do with it), and Backstop tells you when a change to a rule breaks one of them.

Backstop is not on PyPI yet. pip can install it from this repository:

```
python -m pip install git+https://github.com/SidharthX-OPS/backstop
```

The command is called `backstop`. It needs Python 3.11 or newer, and the build tests it on Linux and Windows. It is new and small. [CHANGELOG.md](https://github.com/SidharthX-OPS/backstop/blob/main/CHANGELOG.md) says which parts of it are a promise from the first release on.

## What it does

```
backstop corpus corpus/manifest.yml                # does every rule do what its labels say?
backstop test rule.yml log.evtx                    # does the rule fire on this log?
backstop count rule.yml log.evtx --max-alerts 5    # how many events match, and is that within a budget?
backstop count rule.yml log.evtx --show            # which events are they, and what did the rule see?
backstop seed recording.evtx 17 18 case.jsonl      # cut two events out for a new case, without private names
```

## What a corpus tells you

This repository has one: 28 cases for four rules, cut from public recordings. Researchers ran the attacks in a lab and recorded them, and somebody recorded normal work on a clean Windows.

```
$ backstop corpus corpus/manifest.yml
rule: rules/account_created.yml, 5 cases, TP 2, FN 0, FP 0, TN 3, precision 1.00, recall 1.00
rule: rules/minint_command_line.yml, 8 cases, TP 2, FN 4, FP 0, TN 2, precision 1.00, recall 0.33
rule: rules/minint_registry.yml, 7 cases, TP 6, FN 0, FP 0, TN 1, precision 1.00, recall 1.00
rule: rules/registry_hive_saved.yml, 8 cases, TP 4, FN 1, FP 0, TN 3, precision 1.00, recall 0.80
AS LABELLED: 28 of 28 cases did what their labels say
```

The two `minint` rules look for the same attack: a registry key that switches the Windows event log off. It was recorded six ways. The rule that reads command lines catches two of them, because in the other four no `reg.exe` ever starts. The rule that reads registry events catches all six. The four misses are labelled `missed`, so they stay in the numbers instead of being forgotten.

Now somebody changes `' add '` in the first rule to `'reg add'`, because it reads better:

```
$ backstop corpus corpus/manifest.yml --against corpus/outcomes.json
worse: minint_command_line/cmd was TP, and is FN
worse: minint_command_line/cmd-controlset001 was TP, and is FN
WORSE THAN SAVED: 2 worse, 0 relabelled, 0 gone, 0 better, 0 new
```

The command prompt had written two blanks: `REG  ADD HKEY_LOCAL_MACHINE\SYSTEM\...`. The rule still looks right, and it catches nothing. That is what Backstop is for. (Only the lines about the change are shown.)

[corpus/README.md](https://github.com/SidharthX-OPS/backstop/blob/main/corpus/README.md) explains the labels, and how to add a case.

## In a pull request

Backstop is also a GitHub Action. With this file in `.github/workflows/`, every pull request is checked:

```yaml
name: detections
on: pull_request
permissions:
  contents: read
jobs:
  backstop:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 2 # the change, and the state before it
      - uses: SidharthX-OPS/backstop@main # a version, as soon as there is one
        with:
          manifest: corpus/manifest.yml # the saved outcomes lie next to it, in outcomes.json
```

When a rule gets worse, the check turns red, and GitHub marks the line of the rule that was changed. The page of the run says which cases went wrong, and shows the numbers of every rule.

The pull request is compared with the corpus on its target branch, and not with what it says about itself. So nobody can hide a broken rule. Changing the label, removing the case, saving the new outcomes or changing the recording doesn't make the check green again. If a step back is right, merge it anyway: the red check shows that a person decided it.

For other build servers, `backstop corpus` writes the same results as JUnit XML (`--junit FILE`) and as Markdown (`--summary FILE`).

## Two promises

**Every answer is an exit code.** 0 is yes, 1 is no, and 2 is "no answer". A log that cannot be read in full is a 2 with a reason, never a quiet 1.

**It only works on files.** Backstop replays logs that were recorded earlier. It runs no attack and opens no network connection. It writes only the files that you ask for: the outcomes of a run (`--save`), a report, or a new case (`seed`).

## Which logs it takes

- `.evtx`, as Windows saves it.
- `.jsonl`, one JSON object per line. The keys are the field names that Sigma uses (`Image`, `CommandLine`), or the line is a whole Windows event (`{"Event": {"System": …, "EventData": …}}`).

An `.evtx` file has to be whole. Backstop compares every checksum in it and follows the numbers of the events, so a file that was cut off or changed, or that lost events in the middle, is refused. One loss can't be noticed: events missing at the very end of a log that Windows still had open when it was copied. Nothing in such a file says that they existed. `wevtutil epl` exports a log that is whole.

A rule is only asked about events of its own log source: a rule for `process_creation` never sees the end of a process. The lists cover 33 categories and 42 services of Windows, and the build compares them with SigmaHQ's. A rule for any other log source is asked about every event in the log.

## Which rules it takes

The engine accepts 3,579 of the 3,807 rules in the [SigmaHQ repository](https://github.com/SigmaHQ/sigma) (94%, at commit `7e5653f`). The build fails when that share drops. The others are refused by name and never guessed at:

| Not supported | Rules |
|---|---|
| Keywords without a field | 107 |
| An escaped `*` or `?`, or a placeholder | 86 |
| `\|cidr` | 25 |
| `\|fieldref` | 6 |
| True and false as values | 4 |

SigmaHQ keeps 474 recorded Windows logs next to its rules. For 444 of them it says how many events the rule must match, and for the other 30 that it must match at least one. The build runs all of them: 463 come out right, and 11 belong to rules that are refused. A single wrong result fails the build.

Every change is also checked against the matcher that pySigma brings, on thousands of random rules and events.

## When a file is hostile

Rules and logs come from strangers. More than 40 hostile files are part of the tests: rules that try to run code, logs with a part cut out, texts that forge a line of the answer. Each is refused with exit code 2 and one line that says why. In a pull request, nothing that it brings along is run, and no name in it can give GitHub an order. Regular expressions run on [RE2](https://github.com/google/re2), which needs time in proportion to the text, whatever the pattern says.

[docs/THREAT-MODEL.md](https://github.com/SidharthX-OPS/backstop/blob/main/docs/THREAT-MODEL.md) lists what was tried, what stops it, and what is left.

## Work on it

```
git clone https://github.com/SidharthX-OPS/backstop
cd backstop
python -m venv .venv
```

Activate the environment (`.venv\Scripts\Activate.ps1` in PowerShell, `source .venv/bin/activate` elsewhere), then:

```
python -m pip install --require-hashes -r requirements.lock
python -m pip install --no-deps --no-build-isolation -e .
python -m pytest
```

What was built when, and why, is in [BUILDLOG.md](https://github.com/SidharthX-OPS/backstop/blob/main/BUILDLOG.md). Found a hole? [SECURITY.md](https://github.com/SidharthX-OPS/backstop/blob/main/SECURITY.md) says where to report it.

## Licence

MIT, see [LICENSE](https://github.com/SidharthX-OPS/backstop/blob/main/LICENSE).
