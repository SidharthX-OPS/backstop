"""How much of anything Backstop accepts.

A file does not decide how much memory or time is spent on it: these numbers do.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Limits:
    max_line_bytes: int = 5_000_000  # one line of a .jsonl log
    max_events: int = 5_000_000  # the events of one log
    max_file_bytes: int = 1_000_000  # a file that is read as a whole, such as a rule
    max_depth: int = 50  # lists and objects inside each other. A real rule or event has fewer than ten
    max_condition_tokens: int = 100  # the words and parentheses of one condition
    max_steps: int = 20_000_000  # the steps of comparing one wildcard pattern with one value: about four seconds
