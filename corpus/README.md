# The corpus

28 cases: four rules, held against public recordings of attacks (run by researchers in a lab) and of normal work. `backstop corpus corpus/manifest.yml` runs them all.

| Rule | Looks for | Catches | Known to miss |
|---|---|---|---|
| `minint_command_line` | the key that switches the event log off, on the command line of `reg.exe` | 2 of 6 | PowerShell and Meterpreter, which create the key without `reg.exe` (4) |
| `minint_registry` | the same key, in registry events | 6 of 6 | |
| `registry_hive_saved` | `reg.exe save` on SAM, SECURITY or SYSTEM | 4 of 5 | a copy of the file with `esentutl.exe` (1) |
| `account_created` | a local account created with `net.exe` | 2 of 2 | |

Each of them also has to stay silent: on commands that look alike, such as `net user` without `/add`, and on somebody who sets up an ordinary Windows 7.

## The files

| File | What it holds |
|---|---|
| `manifest.yml` | every case |
| `outcomes.json` | what every case did when the corpus was last changed |
| `rules/` | the four rules. They were written for this corpus and are under the licence of Backstop (MIT) |
| `logs/` | the logs of the cases |
| `sources.yml` | for every log: the public recording, its fingerprint, and the numbers of the events |

## The labels

A label says what is in the log. It is written before the rule is run, from the description of the recording.

| Label | Is the attack in the log? | The rule should | If it fires | If it stays silent |
|---|---|---|---|---|
| `fire` | yes | fire | TP | FN |
| `missed` | yes | fire, and is known not to | TP | FN |
| `silent` | no | stay silent | FP | TN |

A known miss counts as an FN in every run. Labelling it `silent` would make the numbers look better and say something false about the log.

Precision is TP / (TP + FP): when the rule fires, how often is it an attack? Recall is TP / (TP + FN): how many of the attacks does it catch? If there is nothing to divide by, the answer is `n/a`.

## What changed

`--save FILE` writes down the outcome of every case, and `--against FILE` compares a run with it.

| Line | What happened | A step back? |
|---|---|---|
| `worse` | the rule was right about this log, and now it is wrong | yes |
| `relabelled` | the label now says the opposite about the log. The rule did the same as before, or not: look at it | yes |
| `gone` | a case that was saved is not in the corpus any more | yes |
| `exchanged` | the case asks about another log than before, or asks another rule | yes |
| `better` | the rule was wrong about this log, and now it is right | no |
| `new` | a case that was not saved | no |

`exchanged` can only be noticed when the corpus of that time lies around the saved outcomes. In a pull request it does: the GitHub Action takes the corpus of the target branch out of git.

A step back is exit code 1. It can still be right, for example when a wrong label is corrected. Then save the outcomes in the same change and say why.

`--same-as FILE` asks something else: does FILE hold the outcomes of this very run? In a pull request, the answer has to be yes. Otherwise the next comparison would start from a state that never was.

## Add a case

1. Find the events in your recording: `backstop count rule.yml recording.evtx --show` prints the number of every match.
2. Cut them out: `backstop seed recording.evtx 17 18 corpus/logs/new-case.jsonl`. It keeps the fields that rules about processes need, and replaces the names of your PC and your user. `--also TargetObject` keeps one field more. Read what it prints before you publish it.
3. Add the case to `manifest.yml`. Write the label and the note first, and run it afterwards.
4. `backstop corpus corpus/manifest.yml --against corpus/outcomes.json` shows what changed. When you agree, run it with `--save corpus/outcomes.json`, and commit both files.

If the log comes from a public recording, it belongs in `sources.yml` as well.

## Where the logs come from

- Attacks: [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), MIT licence, Copyright (c) 2021 Open Threat Research Forge. Text: [licences/Security-Datasets.txt](licences/Security-Datasets.txt)
- Normal activity: [evtx-baseline](https://github.com/NextronSystems/evtx-baseline) by Nextron Systems, Apache License 2.0. Text: [licences/evtx-baseline.txt](licences/evtx-baseline.txt)

**What was changed:** events were cut out of these recordings and written as lines of JSON, with the field names that Backstop uses. Nothing was added, and no value was edited. `python tools/recut.py DOWNLOADS` proves it: it fetches the recordings, cuts every log again and compares the bytes. The build runs it.

It also runs the four rules on the complete recording of normal activity: 659 process starts and 26,390 new registry keys, and none of them fires.

## What this corpus doesn't tell you

- How often a rule fires in your network. The recordings come from laboratories, and 28 cases are few.
- Which event made a rule fire. The answer is for the log as a whole. `backstop count --show` tells you.
- Whether a label is right. Only a person who reads the note and the log can say that.
