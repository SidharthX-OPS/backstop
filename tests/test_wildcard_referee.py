"""wildcard_match against fnmatch, the matcher of Python itself."""

import fnmatch
import itertools
from collections.abc import Iterator

from hypothesis import given, settings
from hypothesis import strategies as st

from backstop.matcher import wildcard_match


def referee(pattern: str, text: str) -> bool:
    """What Python's own matcher says. It is case-sensitive, so both sides are lower-cased first."""
    return fnmatch.fnmatchcase(text.lower(), pattern.lower())


def every_text(alphabet: str, longest: int) -> Iterator[str]:
    """Every text of up to `longest` characters from the alphabet."""
    for length in range(longest + 1):
        for chars in itertools.product(alphabet, repeat=length):
            yield "".join(chars)


def test_every_short_pattern_against_every_short_text():
    wrong = [
        (pattern, text)
        for pattern in every_text("ab*?", 5)
        for text in every_text("aB*", 4)
        if wildcard_match(pattern, text) != referee(pattern, text)
    ]
    assert wrong == []


@settings(max_examples=1000)
@given(pattern=st.text(alphabet="ab*?\\.", max_size=8), text=st.text(alphabet="abAB*?\\. ", max_size=12))
def test_longer_patterns_and_texts(pattern, text):
    assert wildcard_match(pattern, text) == referee(pattern, text)
