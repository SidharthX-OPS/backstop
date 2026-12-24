"""The doors of Backstop: the only places where the text of a file becomes Python data.

Everything that comes through here was written by somebody else, and may be broken or hostile. A door either hands over
all of it, or refuses with an error that names the file. It never hands over a part and stays quiet about the rest.
"""

import json
import logging
import struct
import unicodedata
import zlib
from collections import Counter
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import yaml
from evtx import PyEvtxParser
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule

from backstop.errors import DataLoadError, RuleLoadError
from backstop.limits import Limits
from backstop.normalize import normalize_windows, with_sysmon_names
from backstop.regex import POLICY

log = logging.getLogger(__name__)  # its name is "backstop.readers"

BOM = b"\xef\xbb\xbf"  # the mark that some Windows programs put in front of UTF-8 text
TOO_DEEP = f"it is nested more than {Limits.max_depth} levels deep"
EVTX_HEADER = 4096  # an .evtx file is a header of this many bytes...
EVTX_CHUNK = 65536  # ...and then chunks of this many bytes, each with a header of its own
EVTX_ADVICE = "If Windows had the log open when it was copied, `wevtutil epl` makes a copy that is whole"


CONTROL = {"Cc", "Zl", "Zp", "Cs"}  # control characters, two more that begin a new line, and half a character
NOTHING = "\ufffe\uffff"  # two numbers that stand for no character, and that no XML file may hold
TURNING = {"LRE", "RLE", "LRO", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI"}  # what turns the direction of a text around


def has_control(text: str) -> bool:
    """Does the text hold a character that changes how a line looks, such as a line break, a tab, an escape, or one
    that makes the rest of the line run backwards? The letters of every script are ordinary characters."""
    return any(
        unicodedata.category(char) in CONTROL or unicodedata.bidirectional(char) in TURNING or char in NOTHING
        for char in text
    )


# ---- YAML and JSON -------------------------------------------------------------------------------------------------
class Strict(yaml.SafeLoader):
    """Reads YAML as safe_load does: a text can only become data. Four more things are refused: a key that is written
    twice, where PyYAML alone would keep the last one; an alias, where one part of the text stands for another; a text
    that is nested too deep; and half a character, which "\\ud800" stands for and which no program can write into a
    file."""

    depth = 0  # how many lists and mappings are open

    def compose_node(self, parent: yaml.Node | None, index: yaml.Node | int | None) -> yaml.Node:
        mark = self.peek_event().start_mark  # type: ignore[no-untyped-call]
        if self.check_event(yaml.AliasEvent):
            raise yaml.constructor.ConstructorError(None, None, "an alias (*name) is not read", mark)
        opens = self.check_event(yaml.CollectionStartEvent)
        self.depth += opens
        if self.depth > Limits.max_depth:
            raise yaml.constructor.ConstructorError(None, None, TOO_DEEP, mark)
        node = super().compose_node(parent, index)
        self.depth -= opens
        if isinstance(node, yaml.ScalarNode):
            try:
                node.value.encode("utf-8")
            except UnicodeEncodeError as e:
                raise yaml.constructor.ConstructorError(None, None, "half a character", mark) from e
        return node

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        keys = Counter(key.value for key, _ in node.value if isinstance(key, yaml.ScalarNode))
        twice = [key for key, count in keys.items() if count > 1]
        if twice:
            problem = f"the key {twice[0]!r} is written twice"
            raise yaml.constructor.ConstructorError(None, None, problem, node.start_mark)
        return super().construct_mapping(node, deep)


def load_yaml(text: str) -> Any:
    """YAML text -> Python data. The one door for YAML."""
    return yaml.load(text, Loader=Strict)  # noqa: S506 - Strict is a SafeLoader that refuses more


def yaml_reason(error: yaml.YAMLError) -> str:
    """Why PyYAML refused a text, on one line: the place and the reason. The text of the file is not repeated."""
    if not isinstance(error, yaml.MarkedYAMLError) or error.problem_mark is None:
        return str(error)
    reason = ", ".join(part for part in (error.context, error.problem) if part)
    return f"line {error.problem_mark.line + 1}, column {error.problem_mark.column + 1}: {reason}"


def no_key_twice(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """json.loads calls this for every object that it has read. Alone, it would keep the last of two equal keys."""
    found = dict(pairs)
    if len(found) != len(pairs):
        [(key, _)] = Counter(key for key, _ in pairs).most_common(1)
        raise ValueError(f"the key {key!r} is written twice")
    return found


def is_too_deep(text: str) -> bool:
    """Does JSON text open more brackets inside each other than the limit allows?

    Asked before the json module gets the text. How deep that module can follow depends on the version of Python and on
    the computer: it was 993 levels on one, and more than 300,000 on another. An answer must not depend on that."""
    if text.count("[") + text.count("{") <= Limits.max_depth:
        return False  # nearly every line of a log ends here
    outside = text.replace("\\\\", "").replace('\\"', "").split('"')[::2]  # every second piece is not inside a string
    depth = 0
    for char in "".join(outside):
        depth += (char in "[{") - (char in "]}")
        if depth > Limits.max_depth:
            return True
    return False


def load_json(text: str) -> Any:
    """JSON text -> Python data. The one door for JSON. Every way in which it can fail is a ValueError."""
    if is_too_deep(text):
        raise ValueError(TOO_DEEP)
    return json.loads(text, object_pairs_hook=no_key_twice)


def whole_text(p: Path, limits: Limits) -> str:
    """The text of a file that is read as a whole. Never more than the limit is taken into memory."""
    with p.open("rb") as f:
        raw = f.read(limits.max_file_bytes + 1)  # one byte more than the limit, and not the rest of the file
    if len(raw) > limits.max_file_bytes:
        raise DataLoadError(f"{p} is larger than {limits.max_file_bytes} bytes, and such a file is read as a whole")
    return raw.decode("utf-8")


# ---- rules ---------------------------------------------------------------------------------------------------------
def load_rule(path: str | Path, limits: Limits = Limits()) -> SigmaRule:
    """The Sigma rule in a file. pySigma gets data to work with, and never the text of the file."""
    p = Path(path)
    log.debug("loading rule from %s", p)
    try:
        data = load_yaml(whole_text(p, limits))
    except FileNotFoundError as e:
        raise RuleLoadError(f"rule file not found: {p}") from e
    except OSError as e:  # a folder, or a file that may not be read
        raise RuleLoadError(f"rule file cannot be read: {p} ({e.strerror})") from e
    except UnicodeDecodeError as e:
        raise RuleLoadError(f"rule file is not UTF-8 text: {p}") from e
    except yaml.YAMLError as e:
        raise RuleLoadError(f"rule file is not valid YAML: {p} ({yaml_reason(e)})") from e
    if data is None:
        raise RuleLoadError(f"rule file has no rules: {p}")
    if not isinstance(data, dict):
        raise RuleLoadError(f"rule file does not have the shape of a Sigma rule: {p}")
    for kind in ("correlation", "filter"):  # the other two kinds of Sigma documents
        if kind in data:
            raise RuleLoadError(f"{p} holds a Sigma {kind}. Backstop takes rules that ask about one event at a time")
    try:
        rules = SigmaCollection.from_dicts([data], policy=POLICY).rules
    except SigmaError as e:
        raise RuleLoadError(f"invalid Sigma rule {p}: {e}") from e
    except (AttributeError, TypeError) as e:
        raise RuleLoadError(f"rule file does not have the shape of a Sigma rule: {p}") from e
    if not rules or not isinstance(rules[0], SigmaRule):  # such as a file that only says `action: global`
        raise RuleLoadError(f"rule file has no rules: {p}")
    log.debug("rule loaded: %s", rules[0].title)
    return rules[0]


# ---- logs ----------------------------------------------------------------------------------------------------------
def read_jsonl(p: Path, limits: Limits) -> Iterator[dict[str, Any]]:
    """A log with one JSON object on every line. No line is read further than the limit."""
    try:
        f = p.open("rb")  # bytes: this function decides how many it takes, and how they become text
    except FileNotFoundError as e:
        raise DataLoadError(f"log not found: {p}") from e
    except OSError as e:
        raise DataLoadError(f"log cannot be read: {p} ({e.strerror})") from e
    with f:
        lineno = 0
        while raw := f.readline(limits.max_line_bytes + 1):  # at most one byte more than the limit
            lineno += 1
            if len(raw) > limits.max_line_bytes:
                raise DataLoadError(f"{p}:{lineno} is longer than {limits.max_line_bytes} bytes")
            if lineno == 1:
                raw = raw.removeprefix(BOM)
            try:
                line = raw.decode("utf-8").strip()
            except UnicodeDecodeError as e:
                raise DataLoadError(f"{p}:{lineno} is not UTF-8 text: {e}") from e
            if not line:
                continue  # a blank line
            try:
                event = load_json(line)
            except ValueError as e:
                raise DataLoadError(f"{p}:{lineno} is not valid JSON: {e}") from e
            if not isinstance(event, dict):  # 5, "text", [1, 2] and null are valid JSON, and not events
                raise DataLoadError(f"{p}:{lineno} is not a JSON object")
            if isinstance(event.get("Event"), dict) and "System" in event["Event"]:
                event = normalize_windows(event["Event"])  # a Windows event that another tool wrote out, still nested
            nested = [field for field, value in event.items() if isinstance(value, dict)]
            if nested:  # the fields that a rule asks for may lie in there, and silence would be a wrong answer
                raise DataLoadError(f"{p}:{lineno} is not a flat event: the field {nested[0]!r} holds an object")
            yield with_sysmon_names(event)


def number_at(block: bytes, at: int, kind: str) -> int:
    """The number that is stored `at` bytes into a block. The kind is "H" for 2 bytes, "I" for 4 and "Q" for 8."""
    number: int = struct.unpack_from("<" + kind, block, at)[0]
    return number


def chunk_events(chunk: bytes, where: str) -> tuple[int, int] | None:
    """The numbers of the first and the last event in one chunk of an .evtx file. None if it holds no event yet."""
    if chunk[:8] != b"ElfChnk\x00" or zlib.crc32(chunk[:120] + chunk[128:512]) != number_at(chunk, 124, "I"):
        raise DataLoadError(f"{where} is damaged: its header does not fit its checksum. {EVTX_ADVICE}")
    end = number_at(chunk, 48, "I")  # where the records of this chunk end
    if end <= 512:
        return None
    if zlib.crc32(chunk[512:end]) != number_at(chunk, 52, "I"):
        raise DataLoadError(f"{where} is damaged: its records do not fit their checksum. {EVTX_ADVICE}")
    return number_at(chunk, 8, "Q"), number_at(chunk, 16, "Q")


def evtx_promise(p: Path) -> int:
    """How many events an .evtx file holds, by its own account.

    Every chunk has to fit its checksums, and the numbers of the events have to run on from chunk to chunk without a
    gap. The header of the file also says how many chunks are in use, but Windows only updates it now and then. In a
    log that was copied while Windows had it open there are often more, so every chunk in the file counts."""
    with p.open("rb") as f:
        head = f.read(EVTX_HEADER)
        if head[:8] != b"ElfFile\x00":
            raise DataLoadError(f"{p} is not an EVTX file: it does not begin with ElfFile")
        size = f.seek(0, 2)  # 2 means: counted from the end. The result is the size of the file
        in_use = number_at(head, 42, "H") if len(head) == EVTX_HEADER else 0
        if (size - EVTX_HEADER) % EVTX_CHUNK or size < EVTX_HEADER + in_use * EVTX_CHUNK:
            raise DataLoadError(f"{p} is cut off: {size} bytes is not a header and the whole chunks that it names")
        if zlib.crc32(head[:120]) != number_at(head, 124, "I"):
            raise DataLoadError(f"{p} is damaged: the header of the file does not fit its checksum")
        f.seek(EVTX_HEADER)
        spans = []  # the (first, last) of every chunk that holds events
        for number in range(1, (size - EVTX_HEADER) // EVTX_CHUNK + 1):
            chunk = f.read(EVTX_CHUNK)
            if number > in_use and not any(chunk):
                continue  # room that Windows has set aside and not used yet
            span = chunk_events(chunk, f"{p}, chunk {number},")
            if span:
                spans.append(span)
    if not spans:
        return 0
    spans.sort()  # a log that is full starts again at its first chunk, so the oldest events can stand anywhere
    begin = 1 if number_at(head, 8, "Q") == 0 else spans[0][0]  # 0: no chunk was overwritten, so nothing may be missing
    due = begin
    for first, last in spans:
        if first != due:
            missing = f"event number {due} is due, and the next one there is {first}"
            raise DataLoadError(f"{p} is not whole: {missing}. {EVTX_ADVICE}")
        due = last + 1
    return due - begin


def read_evtx(p: Path, limits: Limits) -> Iterator[dict[str, Any]]:
    """A log as Windows saves it. A library reads the format. This function checks that nothing was lost or changed."""
    try:
        promised = evtx_promise(p)
        records = PyEvtxParser(str(p)).records_json()
    except FileNotFoundError as e:
        raise DataLoadError(f"log not found: {p}") from e
    except (OSError, RuntimeError) as e:  # what the library raises for a file that it cannot read
        raise DataLoadError(f"log cannot be read as an EVTX file: {p} ({e})") from e
    seen = 0
    while True:
        try:
            record = next(records, None)
            if record is None:
                break  # the end of the file, as far as the library can tell
            if len(record["data"]) > limits.max_line_bytes:
                raise ValueError(f"it is longer than {limits.max_line_bytes} characters")
            event = load_json(record["data"])["Event"]
            if not isinstance(event, dict) or "System" not in event:
                raise ValueError("it is not an event of Windows")
        except (OSError, RuntimeError, ValueError, KeyError, TypeError) as e:
            raise DataLoadError(f"{p}: the record after record {seen} cannot be read: {e}") from e
        seen += 1
        yield with_sysmon_names(normalize_windows(event))
    if seen != promised:  # the library passes over what it cannot read, and says nothing
        raise DataLoadError(f"{p} cannot be read in full: it holds {promised} events, and {seen} could be read")


Reader = Callable[[Path, Limits], Iterator[dict[str, Any]]]
READERS: dict[str, Reader] = {".jsonl": read_jsonl, ".evtx": read_evtx}


def read_events(path: str | Path, limits: Limits = Limits()) -> Iterator[dict[str, Any]]:
    """The events of a log, one at a time, as flat dicts. The ending of the file name chooses the reader."""
    p = Path(path)
    reader = READERS.get(p.suffix.lower())
    if reader is None:
        raise DataLoadError(f"{p}: no reader for the ending {p.suffix!r}. Backstop reads {', '.join(READERS)}")
    log.debug("reading events from %s", p)
    for number, event in enumerate(reader(p, limits), start=1):
        if number > limits.max_events:
            raise DataLoadError(f"{p} holds more than {limits.max_events} events")
        yield event
