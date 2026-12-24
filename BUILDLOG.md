# Backstop build log

**Next step:** review the pull request of stage 1, then stage 2.

## Now
Stage 1 of 7 is built and waits for review.

## Log
2026-10-11  Phase 1 done. Machine ready, self-check passed.
2026-10-11  Phase 2 done. Skeleton runs, repository is public.
2026-10-11  Decision: the rebuild-from-memory target is Mar 14, 2027. I started Oct 11 and my end-sem exams are in December.
2026-10-11  Deviation: the guide’s Sidharth curriculum path was unavailable; BACKSTOP_VAULT is C:\Users\Night-Forge\OneDrive\Documents\all-study-doc-20260712T040514Z-2-001\all-study-doc\real-nightforge\career-board\curriculum.
2026-12-24  New plan: seven stages in place of the phases. Claude writes the code. Sidharth reviews it, and decides on labels, the threat model and the release. The plan changed because pySigma can now match events itself (since 9 November), so the labelled cases matter more than the matcher.
2026-12-24  Stage 1, foundation. Backstop can load a Sigma rule and a log with one JSON object per line. Both come from strangers, so there is one door for YAML and one for JSON, and each of them refuses more than it has to: a key that is written twice, an alias, a line that is too long, an event in a shape it does not know. A refusal names the file and ends with exit code 2, because "could not read it" must never look like "the rule did not fire".
2026-12-24  Moved to pySigma 2.5. It refuses more by itself (it takes control characters out of a title) and brings RE2, which stage 2 needs.
2026-12-24  CI is set up for Linux and Windows, with the oldest and the newest Python. It installs only what requirements.lock names, fingerprint by fingerprint, and names every action by the commit it was read at.
