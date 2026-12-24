# The threat model

Who could do harm through Backstop, through which door, what stops them, and what is left.

Every file name in this text is a hostile file that `tests/test_hostile.py` hands to the command line. A test fails if this text and that table stop agreeing.

## What is worth protecting

1. **The truth of an answer.** A wrong "did not fire" is worse than no answer, because somebody believes it.
2. **The machine that runs Backstop:** your PC, and the build server that tests every pull request. Nobody else's program may run there, and nobody may bring it to a stop.
3. **What is private there:** the names in your recordings, the files next to the corpus, and the keys of a build server.

## Who, and how

Nobody has to break in. It is enough to send a file: a pull request with a rule, a log or a case, a "dataset" to download, or a new version of a library. They want a rule to pass that does something else than it says, or to run their own program, to stop the builds, or to read what lies on the machine.

## The boundary

```
      NOT TRUSTED                       |        BACKSTOP                  |     PROTECTED
                                        |                                  |
  rules, manifests, saved outcomes  ----+-->  load_yaml, load_json         |   other machines,
  .jsonl logs                       ----+-->  read_jsonl                   |   keys, passwords
  .evtx logs                        ----+-->  read_evtx, and a library     |
                                        |            |                     |
                                        |            v                     |
                                        |     plain data -> an answer      |
                                        |     and an exit code         X---+   no connection is opened,
                                        |                                  |   and no key is held
```

The doors are the only places where a file becomes data. A door hands over all of a file, or refuses it by name. It never hands over a part and stays quiet about the rest.

An answer has readers of its own, and each of them obeys some characters: a terminal, a browser, the build machine of GitHub. So there are doors out as well (`report.py`). A name goes through them as text, whatever it says.

## What was tried

### A rule, a manifest or saved outcomes

| What was sent | The harm | What happens |
|---|---|---|
| `object.yml`: a tag that asks Python to call a function | runs somebody's code | Refused. The loader can only build plain data |
| `key-twice.yml`, `two-rules.yml`: two conditions, or two rules in one file | the rule that a person reads is not the one that runs | Refused |
| `aliases.yml`: 400 bytes that stand for 262,144 values | takes the memory | Refused. No alias is read |
| `many-keys.yml`, `large.yml` | takes the time or the memory | Refused, in seconds |
| `deep.yml`, `deep.json`: thousands of lists inside each other | crashes one computer, and is read by another | Refused on every one. A text may be nested 50 levels deep. Real rules and events have at most 5 |
| `parentheses.yml`, `not-not.yml`: conditions that are correct, and nested 300 and 90 levels deep | crashes the parser | Refused. A condition has at most 100 words and parentheses. The longest public one has 83 |
| `regex-bomb.yml`, `lookahead.yml` | takes the memory, or the time | Refused by RE2 |
| `half-a-letter.yml`: half of a Unicode character | crashes the libraries | Refused |
| `backtracking.yml`: the pattern `^(a+)+$` | keeps most engines busy for years | Answered at once. RE2 needs time in proportion to the text |
| `dashes.yml`: one value with 30 dashes, which stands for 5 to the power of 30 spellings | takes the memory | Refused by pySigma |
| `nobody.yml`: a condition that names no selection | a rule that can never fire looks healthy | Refused |
| `correlation.yml`, `utf16.yml` | misread as something else | Refused by name |
| `id-line.yml`, `id-backwards.yml`: an id with a line break, or one that turns the line around | forges a line of the answer | Refused. In every other text, such as a title or a command line, the character is written out as `\n` or `\u202e` |
| `id-nothing.yml`: an id with U+FFFF, a number that stands for no character | a JUnit file that no program can read | Refused |
| `way-out.yml`, and a folder that is really a link to somewhere else | reads files outside the corpus | Refused |
| `no-cases.yml`, `version-true.yml`, `version-true.json`, `id-twice.json` | a corpus that checks nothing, or something else than it says | Refused |

A label that is changed to fit a broken rule is not refused, because it is a legal change. `backstop corpus --against` reports it as a step back.

### A log

| What was sent | The harm | What happens |
|---|---|---|
| `empty.jsonl`, `other-events.jsonl`, `no-events.evtx`: nothing that the rule asks about | silence about nothing looks like a rule that stays quiet | Refused |
| `cut-off.evtx`, `one-bit.evtx`, `chunk-gone.evtx`, `nothing-inside.evtx` | the library passes over what it can't read, and says nothing | Refused. Backstop works out from the file how many events there must be |
| `nested.jsonl`, `point-id.jsonl`, `list-id.jsonl`, `list-channel.jsonl`: the shape of another program | the attack is in there, and the rule does not see it | Refused |
| `key-twice.jsonl`: `Image` is written twice | the last one hides the first | Refused |
| `long-line.jsonl`: a line without an end | takes the memory | Refused after 5 MB. The rest of the line is never read |
| `digits.jsonl`, `deep.jsonl`, `many-keys.jsonl` | crashes, or takes the time | Refused |
| `utf16.jsonl`, `text.evtx` | another format under a false name | Refused |
| `slow.yml` with `slow.jsonl`: a wildcard pattern and a value that were built for each other | takes minutes, and days at the largest sizes | Refused after 20 million steps, about four seconds |

An `.evtx` file is unpacked by compiled code that is not part of Backstop. 2,600 forged files with correct checksums did not crash it. A file of 70 KB can unpack into 48 million letters: the library stops at 16 MB for one event, and Backstop refuses an event of more than 5 million letters.

### A pull request

The GitHub Action runs `tools/gate.py`. The one who opens the pull request may be a stranger, or an assistant that was told to make the check green. `tests/test_gate.py` tries all of this on real git repositories.

| What was tried | The harm | What happens |
|---|---|---|
| The rule breaks. The same pull request changes its label and saves the new outcomes | the check stays green | Red. The outcomes on the target branch count, and not the ones that the pull request brings along |
| It also changes the recording until the broken rule fires again | the check stays green | Red. Every log is compared with the one on the target branch |
| A case is removed, or asks a rule that does fire | the check stays green | Red |
| Files named `json.py` and `git.exe` lie at the top of the repository | somebody's program runs in the place of the real one, and can decide the result | Not run. Python takes modules from its own folders only (`-I`), and git comes from the folders in PATH |
| An id says `::error file=README.md::` or `##[error]`, which are orders to GitHub's build machine | false marks, or marks that go missing | Written as text. And while Backstop runs, GitHub takes no orders at all |
| An id holds `\|`, `<` or a link in Markdown | another table, or a link to somewhere, in the summary | Shown letter by letter |
| The workflow uses `pull_request_target`, checks out another commit or has no history | the check looks at something else than the change | No answer, which is red. The reason says what to set |
| An earlier change keeps the manifest out of git's archives (`export-ignore`), or the saved outcomes are not in git at all | the check compares nothing, and stays green | No answer, which is red |

**What a stranger's code can do.** In a repository that only runs Backstop, nothing of theirs is run. In this repository the tests of a pull request run, and that is their code. It can make its own checks green. It can't change the repository, publish anything or read a key: the machine is thrown away afterwards, its token can only read, and it gets no secret.

### What is installed

| What could happen | What stops it |
|---|---|
| a new version of a library brings somebody's code | `requirements.lock` names every package with its version and the fingerprints of its files. The build installs nothing else. The GitHub Action installs the 16 packages that are needed to run, from `requirements-run.lock`, and never builds one |
| a library starts to talk to the web | `tests/test_offline.py` runs the whole corpus while every connection fails, and names the libraries that a run may load |
| a step of the build is replaced | every action is named by the fingerprint of a commit |
| a pull request runs on the build server | the job can only read, gets no secret, and ends after ten minutes. `tests/test_ci.py` holds that |
| somebody publishes a false release | PyPI takes the package from the workflow `release` of this repository only, and a person has to approve it. The workflow checks that somebody has to, and publishes nothing otherwise. There is no password that could be stolen. The job that publishes runs none of our code |

### What leaves this PC

`backstop seed` cuts events out of your own recording. It keeps only the fields on a list, and it replaces the names of the PC, the user and the domain, their short forms such as `MORGAN~1`, and the number of the PC in every account. It prints what it wrote, so that you read it before it is published.

## What is left

**A person stands in the way, and not code.** Each of these goes wrong on the day nobody looks.

| What | What to look at |
|---|---|
| A rule file full of patterns that were built for one long value. Each comparison ends after seconds, but a thousand of them take an hour | Read a rule before you merge it. On the build server, the time limit ends the job, and such a job is never green |
| A log that names a field in another way, such as `image` for `Image`, stays silent | Give every new kind of log a case with the label `fire` before it gets a `silent` one |
| A forged `.evtx` file with new checksums is believed | Where does it come from? In this corpus, `corpus/sources.yml` pins every recording |
| Events that are missing at the very end of a log that Windows still had open | Export logs with `wevtutil epl` |
| A label that is wrong | Read the note, and open the log |
| A name in encoded text, such as Base64, that `seed` can't find | Read every line of a case before you publish it |
| A pull request that changes `.github`, `action.yml`, `tools` or the tests. Whoever changes the workflow decides what is checked | Read that part of the diff first |
| A rule that no case asks about | Nothing here notices when it breaks. Give every rule a case with the label `fire` |
| Whoever controls the GitHub account can release bad code, with a good signature | Two-factor authentication on GitHub and on PyPI, and a look at the run before it is approved |

**Accepted.**

| What | Why |
|---|---|
| Limits are ceilings. A line of 5 MB can cost 104 MB of memory, and a rule file of 1 MB can cost 313 MB and ten seconds | The sender can't raise the ceiling, and Backstop reads one file at a time |
| pySigma, PyYAML, RE2 and `evtx` run on every file that anybody sends. A mistake in one of them is a mistake in Backstop | They are the smallest set that works. The machine they run on holds no key |
| Letters that look like other letters are printed as they are | The exit code can't be changed that way |
| `backstop test` stops reading a log at the first event that fires | One event is enough for a yes. A no, a count and a corpus with `silent` cases read the whole log |

## When to read this again

When there is a new format, a new command or option, a new library, a new workflow, or a file that did something this text does not describe.
