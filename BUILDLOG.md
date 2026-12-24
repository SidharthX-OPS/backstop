# Backstop build log

**Next step:** review the pull requests of stages 1 and 2, in that order. Then stage 3.

## Now
Stages 1 and 2 of 7 are built and wait for review.

## Log
2026-10-11  Phase 1 done. Machine ready, self-check passed.
2026-10-11  Phase 2 done. Skeleton runs, repository is public.
2026-10-11  Decision: the rebuild-from-memory target is Mar 14, 2027. I started Oct 11 and my end-sem exams are in December.
2026-10-11  Deviation: the guide’s Sidharth curriculum path was unavailable; BACKSTOP_VAULT is C:\Users\Night-Forge\OneDrive\Documents\all-study-doc-20260712T040514Z-2-001\all-study-doc\real-nightforge\career-board\curriculum.
2026-12-24  New plan: seven stages in place of the phases. Claude writes the code. Sidharth reviews it, and decides on labels, the threat model and the release. The plan changed because pySigma can now match events itself (since 9 November), so the labelled cases matter more than the matcher.
2026-12-24  Stage 1, foundation. Backstop can load a Sigma rule and a log with one JSON object per line. Both come from strangers, so there is one door for YAML and one for JSON, and each of them refuses more than it has to: a key that is written twice, an alias, a line that is too long, an event in a shape it does not know. A refusal names the file and ends with exit code 2, because "could not read it" must never look like "the rule did not fire".
2026-12-24  Moved to pySigma 2.5. It refuses more by itself (it takes control characters out of a title) and brings RE2, which stage 2 needs.
2026-12-24  CI is set up for Linux and Windows, with the oldest and the newest Python. It installs only what requirements.lock names, fingerprint by fingerprint, and names every action by the commit it was read at.
2026-12-24  Stage 2, the matcher. `backstop test` says whether a rule fires on a log, and `backstop count` how often. The matcher has three parts: a wildcard comparison with two pointers, a parser for the small language of a condition, and a walk over the tree that the parser makes. It follows the guide, with four additions: a selection written as a list of maps, null, values in several spellings (`windash`, `base64offset`), and flags of a regular expression. The first of them was the reason for 191 of 218 refusals on the recorded logs of SigmaHQ.
2026-12-24  Two renames against the guide. `fp_rate` is `count_matches` now, because it returns two numbers and no rate. `field_matches` is `value_matches`, because null is a question about the field and is answered one level up.
2026-12-24  Regular expressions moved from Python's own engine to RE2. A pattern such as (a+)+$ kept the old engine busy without end, and no limit could stop that. RE2 answers in time that grows with the text. It prints refused patterns to the screen by itself, so that is switched off.
2026-12-24  Found while testing: pySigma 2.5 runs out of stack on about twenty parentheses inside each other. That was a crash, and is a refusal now. The deepest public rule has two.
2026-12-24  How the matcher was checked: 3,000 random rules with random events against pySigma's own matcher, every short wildcard pattern against Python's fnmatch, and 117 deliberate small breaks of matcher.py. The tests caught 115 of them. The other two change nothing that can be observed.
