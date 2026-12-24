"""Cut a recording down to the events of one case, in a form that may leave this PC."""

import os
import platform
import re
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from backstop.errors import DataLoadError

Event = dict[str, Any]

# What a case keeps of an event. A list of what may go is safe against a field that nobody thought of
KEEP = (
    "EventID",
    "Channel",
    "Provider_Name",
    "Image",
    "OriginalFileName",
    "CommandLine",
    "User",
    "IntegrityLevel",
    "ParentImage",
    "ParentCommandLine",
)
ACCOUNT = re.compile(r"S-1-5-21-\d+-\d+-\d+", re.IGNORECASE)  # the middle belongs to one PC


def pick(events: Iterable[Event], numbers: Sequence[int]) -> list[Event]:
    """The events with these numbers, in this order. The first event of a log is number 1."""
    wanted = set(numbers)
    found = {}
    last = 0
    for last, event in enumerate(events, start=1):  # the log is read to its end, so a broken one is refused
        if last in wanted:
            found[last] = event
    for number in numbers:
        if number not in found:
            raise DataLoadError(f"there is no event {number}: the log has {last} events, and the first is number 1")
    return [found[number] for number in numbers]


def private_names() -> dict[str, str]:
    """The names that must not leave this PC, and what is written in their place. The longest name comes first."""
    names = {
        os.environ.get("USERDNSDOMAIN", ""): "domain.test",
        os.environ.get("USERDOMAIN", ""): "DOMAIN",  # on a PC of your own, this is the name of the PC as well
        os.environ.get("COMPUTERNAME", ""): "WORKSTATION",
        platform.node(): "WORKSTATION",
        os.environ.get("USERNAME", ""): "alice",
        Path.home().name: "alice",
    }
    return {name: names[name] for name in sorted(names, key=len, reverse=True) if name}


def scrub(text: str, names: dict[str, str]) -> str:
    """Replace every private name that stands as a word of its own, in capital or small letters.

    Two things identify a PC without its name. The number of an account (S-1-5-21-...) loses the part that belongs to
    the PC. And Windows has a short form for the long name of a folder, such as MORGAN~1 for morganlefay."""
    text = ACCOUNT.sub("S-1-5-21-0-0-0", text)
    for name, stand_in in names.items():
        forms = re.escape(name)
        plain = name.replace(" ", "").replace(".", "")
        if len(name) > 8 or plain != name:
            forms += "|" + re.escape(plain[:6]) + r"~\d"
        text = re.sub(rf"(?<![\w-])(?:{forms})(?![\w-])", stand_in, text, flags=re.IGNORECASE)
    return text


def cut(event: Event, names: dict[str, str], also: Sequence[str] = ()) -> tuple[Event, list[str]]:
    """What may leave this PC of an event, and the fields in which a private name was replaced."""
    kept, changed = {}, []
    for field in dict.fromkeys((*KEEP, *also)):  # each field once
        value = event.get(field)
        if value is None:
            continue
        if isinstance(value, list | dict):  # a name inside it would not be found
            raise DataLoadError(f"the field {field} holds a list or an object, and cannot be searched for names")
        kept[field] = scrub(value, names) if isinstance(value, str) else value
        if kept[field] != value:
            changed.append(field)
    return kept, changed
