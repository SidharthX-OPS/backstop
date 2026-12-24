# Changelog

## 0.1.0 (not released yet)

The first release.

- `backstop test`: does a rule fire on a log?
- `backstop count`: how many events match, which ones are they, and is that within a budget?
- `backstop corpus`: does every rule do what the labels say, and did anything get worse?
- `backstop seed`: cut the events of one case out of a recording, without private names.
- Logs as Windows saves them (`.evtx`), and with one JSON object per line (`.jsonl`).
- A GitHub Action that turns a pull request red when a rule gets worse.

From here on, these are a promise: the exit codes (0 is yes, 1 is no, 2 is "no answer"), the names of the commands and their options, the two files of a corpus (`version: 1`), and the input of the GitHub Action. A release that has to break one of them says so here, in its first line.
