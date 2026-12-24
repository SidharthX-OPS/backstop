# Backstop

Tests for [Sigma](https://sigmahq.io) detection rules.

`sigma match` tells you which rules fired on a log. Backstop is for the next question: is that what should have happened? You keep labelled cases (a rule, a recorded log, and what the rule should do with it), and Backstop tells you when a change to a rule breaks one of them.

**Under construction, in the open.** Not on PyPI yet.

| Stage | What it adds | State |
|---|---|---|
| 1 | Loading rules and logs safely, exit codes, a build server for Linux and Windows | built |
| 2 | The matcher, `backstop test` and `backstop count` | built |
| 3 | Windows `.evtx` logs | built |
| 4 | The corpus: labelled cases from public recordings | next |
| 5 | The threat model | |
| 6 | Pull requests that turn red when a rule gets worse | |
| 7 | The first release | |

## What works today

```
backstop test rule.yml log.evtx                    # does the rule fire on this log?
backstop count rule.yml log.evtx --max-alerts 5    # how many events match, and is that within a budget?
```

## Two promises

**Every answer is an exit code.** 0 is yes, 1 is no, and 2 is "no answer". A log that cannot be read in full is a 2 with a reason, never a quiet 1.

**It only reads files.** Backstop replays logs that were recorded earlier. It runs no attack and opens no network connection.

## Which logs it takes

- `.evtx`, as Windows saves it.
- `.jsonl`, one JSON object per line. The keys are the field names that Sigma uses (`Image`, `CommandLine`), or the line is a whole Windows event (`{"Event": {"System": …, "EventData": …}}`).

An `.evtx` file has to be whole. Backstop compares every checksum in it and follows the numbers of the events, so a file that was cut off, changed, or lost some events is refused. A log that was copied while Windows was writing to it can be refused as well. `wevtutil epl` exports one that is whole.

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

SigmaHQ keeps 474 recorded Windows logs next to its rules, each with the number of events that the rule must match. The build runs all of them: 463 give that number, and 11 belong to rules that are refused. A single wrong number fails the build.

Every change is also checked against the matcher that pySigma brings, on thousands of random rules and events. Regular expressions run on [RE2](https://github.com/google/re2), so no pattern can keep the tool busy forever.

## Install from source

Python 3.11 or newer:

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

## Licence

MIT, see [LICENSE](LICENSE). What was built when, and why, is in [BUILDLOG.md](BUILDLOG.md).
