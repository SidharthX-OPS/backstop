"""The one engine for regular expressions: RE2.

Python's own engine tries one way after another, and a short pattern such as (a+)+$ can keep it busy for years. RE2
needs time in proportion to the text, whatever the pattern says. The price is that it knows no lookaround and no
backreferences: a rule that uses one is refused when it is loaded.
"""

import re
from functools import lru_cache
from typing import cast

import re2  # type: ignore[import-untyped]
from sigma.policy import SigmaPolicy
from sigma.policy.regex_engine import RE2RegexEngine, RegexPattern

LETTERS = {re.IGNORECASE: "i", re.MULTILINE: "m", re.DOTALL: "s"}  # a flag -> how it is written inside a pattern


class QuietRE2(RE2RegexEngine):
    """pySigma's engine, without the messages that RE2 prints itself. They repeat a refused pattern as it is, control
    characters included, and so a rule could write lines into the log of a build."""

    def compile(self, pattern: str, flags: int = 0) -> RegexPattern:
        letters = "".join(letter for flag, letter in LETTERS.items() if flags & flag)
        options = re2.Options()
        options.log_errors = False
        return cast(RegexPattern, re2.compile(f"(?{letters}){pattern}" if letters else pattern, options))


POLICY = SigmaPolicy(regex_engine=QuietRE2())  # pySigma checks every pattern with this while it reads a rule


@lru_cache(maxsize=1024)
def compiled(pattern: str) -> RegexPattern:
    """A pattern is compiled once, and not once for every event."""
    return POLICY.regex_engine.compile(pattern)


def found_in(pattern: str, text: str) -> bool:
    """Does the pattern fit anywhere in the text? Capital letters count, unless the pattern begins with (?i)."""
    try:
        return compiled(pattern).search(text) is not None
    except UnicodeEncodeError:  # half a character, which Windows allows in a command line and RE2 cannot take
        whole = text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
        return compiled(pattern).search(whole) is not None
