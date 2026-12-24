"""How many of the public Sigma rules does the engine accept, and why does it refuse the others?

usage: python tools/coverage.py FOLDER [MINIMUM]

FOLDER is a copy of the repository SigmaHQ/sigma. With a MINIMUM, a percentage such as 94, the script ends with exit
code 1 when fewer rules are accepted. Nothing is matched here: a rule is loaded and set up, as `backstop test` does
before it reads the first event.
"""

import re
import sys
from collections import Counter
from pathlib import Path

from backstop.engine import count_matches
from backstop.errors import BackstopError
from backstop.readers import load_rule


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print(__doc__, file=sys.stderr)
        return 2
    files = sorted(Path(sys.argv[1]).glob("rules*/**/*.yml"))
    if not files:
        print(f"no rules below {sys.argv[1]}", file=sys.stderr)
        return 2
    reasons: Counter[str] = Counter()
    for file in files:
        try:
            count_matches(load_rule(file), [])
        except BackstopError as e:
            reason = str(e).replace(str(file), "FILE")
            reasons[re.sub(r"'[^']*'", "NAME", reason)[:110]] += 1
    accepted = len(files) - reasons.total()
    share = 100 * accepted / len(files)
    print(f"{accepted} of {len(files)} public rules are accepted ({share:.1f}%)")
    for reason, count in reasons.most_common():
        print(f"{count:5}  {reason}")
    return 1 if len(sys.argv) == 3 and share < float(sys.argv[2]) else 0


if __name__ == "__main__":
    sys.exit(main())
