# Backstop

Tests for [Sigma](https://sigmahq.io) detection rules.

`sigma match` tells you which rules fired on a log. Backstop is for the next question: is that what should have happened? You keep labelled cases (a rule, a recorded log, and what the rule should do with it), and Backstop tells you when a change to a rule breaks one of them.

**Under construction, in the open.** Not on PyPI yet.

| Stage | What it adds | State |
|---|---|---|
| 1 | Loading rules and logs safely, exit codes, a build server for Linux and Windows | built |
| 2 | The matcher, `backstop test` and `backstop count` | next |
| 3 | Windows `.evtx` logs | |
| 4 | The corpus: labelled cases from public recordings | |
| 5 | The threat model | |
| 6 | Pull requests that turn red when a rule gets worse | |
| 7 | The first release | |

## Two promises

**Every answer is an exit code.** 0 is yes, 1 is no, and 2 is "no answer". A log that cannot be read in full is a 2 with a reason, never a quiet 1.

**It only reads files.** Backstop replays logs that were recorded earlier. It runs no attack and opens no network connection.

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
