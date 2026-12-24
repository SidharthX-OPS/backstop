"""Reading .evtx: a file is handed over in full, or it is refused.

The library that reads the format passes over what it cannot read, and says nothing. Every test here is about noticing.
The records come from a stand-in for the library, because a real recording holds names. Real files are read by
tools/referee.py: 474 logs that Windows wrote.
"""

import json
import struct
import zlib

import pytest

from backstop.errors import DataLoadError
from backstop.readers import evtx_promise, read_events

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def record(number, **fields):
    """One record, as the library hands it over: a dict whose "data" is JSON text."""
    event = {"System": {"EventID": 1, "Channel": SYSMON, "EventRecordID": number}, "EventData": fields}
    return {"event_record_id": number, "timestamp": "2026-10-06 11:02:15 UTC", "data": json.dumps({"Event": event})}


NO_EVENT_YET = (1, 2**64 - 1)  # what Windows writes into the first chunk of a new log, in place of (first, last)


def outline(path, chunks, in_use=None, oldest=0, spare=0):
    """The outline of an .evtx file, checksums included. For each (first, last) there is one chunk whose header says
    that it holds the records first..last, and in the place of the records there are zeros. The header of the file
    says how many chunks are in use and which is the oldest. At the end there can be spare chunks, not used yet."""
    head = bytearray(4096)
    struct.pack_into("<8sQ", head, 0, b"ElfFile\x00", oldest)
    struct.pack_into("<H", head, 42, len(chunks) if in_use is None else in_use)
    struct.pack_into("<I", head, 124, zlib.crc32(head[:120]))
    data = bytes(head)
    for first, last in chunks:
        chunk = bytearray(65536)
        struct.pack_into("<8sQQ", chunk, 0, b"ElfChnk\x00", first, last)
        end = 512 if (first, last) == NO_EVENT_YET else 600  # the records begin at byte 512 and end here
        struct.pack_into("<I", chunk, 48, end)
        struct.pack_into("<I", chunk, 52, zlib.crc32(chunk[512:end]))
        struct.pack_into("<I", chunk, 124, zlib.crc32(chunk[:120] + chunk[128:512]))
        data += bytes(chunk)
    path.write_bytes(data + bytes(65536 * spare))
    return path


@pytest.fixture
def evtx_file(tmp_path, monkeypatch):
    """Hand a test a function that makes an .evtx file which "holds" the given records."""

    def make(records, claims=None):
        class Library:
            def __init__(self, path):
                pass

            def records_json(self):
                for item in records:
                    if isinstance(item, Exception):
                        raise item
                    yield item

        monkeypatch.setattr("backstop.readers.PyEvtxParser", Library)
        return outline(tmp_path / "e.evtx", [(1, len(records) if claims is None else claims)])

    return make


def test_every_record_becomes_a_flat_event(evtx_file):
    p = evtx_file([record(1, Image="C:\\w\\whoami.exe"), record(2, Image="C:\\w\\cmd.exe")])
    top = {"EventID": 1, "Channel": SYSMON, "Provider_Name": None}
    assert list(read_events(p)) == [top | {"Image": "C:\\w\\whoami.exe"}, top | {"Image": "C:\\w\\cmd.exe"}]


def test_a_missing_file_is_refused(tmp_path):
    with pytest.raises(DataLoadError, match="log not found"):
        list(read_events(tmp_path / "nope.evtx"))


def test_a_folder_is_refused(tmp_path):
    (tmp_path / "folder.evtx").mkdir()
    with pytest.raises(DataLoadError, match="log cannot be read"):
        list(read_events(tmp_path / "folder.evtx"))


@pytest.mark.parametrize(
    "content", [b"", b"not an evtx file", b'{"Image": "whoami.exe"}\n' * 400], ids=["empty", "text", "JSON lines"]
)
def test_a_file_under_a_false_name_is_refused(tmp_path, content):
    p = tmp_path / "e.evtx"
    p.write_bytes(content)
    with pytest.raises(DataLoadError, match="is not an EVTX file"):
        list(read_events(p))


# ---- the library stumbles ------------------------------------------------------------------------------------------
def test_a_record_that_the_library_cannot_read_is_a_refusal(evtx_file):
    p = evtx_file([record(1, Image="a.exe"), RuntimeError("the chunk is damaged")])
    with pytest.raises(DataLoadError, match="the record after record 1 cannot be read: the chunk is damaged"):
        list(read_events(p))


def test_a_record_that_is_not_an_event_is_a_refusal(evtx_file):
    with pytest.raises(DataLoadError, match="the record after record 0 cannot be read"):
        list(read_events(evtx_file([{"event_record_id": 1, "data": "this is not JSON"}])))


def test_a_library_that_hands_over_less_than_the_file_holds_is_noticed(evtx_file):
    p = evtx_file([record(1, Image="a.exe"), record(2, Image="b.exe")], claims=3)
    with pytest.raises(DataLoadError, match="it holds 3 events, and 2 could be read"):
        list(read_events(p))


def test_the_real_library_reads_nothing_from_zeros_and_that_is_noticed(tmp_path):
    with pytest.raises(DataLoadError, match="it holds 5 events, and 0 could be read"):
        list(read_events(outline(tmp_path / "e.evtx", [(1, 3), (4, 5)])))


# ---- the file is not whole -----------------------------------------------------------------------------------------
def test_the_chunks_say_how_many_events_there_are(tmp_path):
    assert evtx_promise(outline(tmp_path / "e.evtx", [(1, 3), (4, 5)])) == 5


@pytest.mark.parametrize("chunks", [[], [NO_EVENT_YET]], ids=["no chunk", "an empty chunk"])
@pytest.mark.parametrize("oldest", [0, 5])
def test_a_log_without_events_promises_none_and_is_read(tmp_path, chunks, oldest):
    p = outline(tmp_path / "e.evtx", chunks, oldest=oldest, spare=2)
    assert evtx_promise(p) == 0 and list(read_events(p)) == []


def test_a_log_that_windows_had_open_holds_more_than_its_header_says(tmp_path):
    p = outline(tmp_path / "e.evtx", [(1, 3), (4, 5), (6, 9)], in_use=1, spare=4)
    assert evtx_promise(p) == 9


def test_a_full_log_begins_again_at_its_first_chunk(tmp_path):
    p = outline(tmp_path / "e.evtx", [(21, 30), (31, 35), (8, 20)], oldest=2)
    assert evtx_promise(p) == 28  # the numbers 8 to 35. The first seven were overwritten, and that is no damage


@pytest.mark.parametrize(
    ("chunks", "due", "found"),
    [([(1, 3), (6, 9)], 4, 6), ([(4, 5), (6, 9)], 1, 4), ([(1, 3), (1, 3)], 4, 1)],
    ids=["in the middle", "at the beginning", "a chunk twice"],
)
def test_events_that_are_missing_are_noticed_although_every_chunk_is_whole(tmp_path, chunks, due, found):
    p = outline(tmp_path / "e.evtx", chunks)
    with pytest.raises(DataLoadError, match=f"number {due} is due, and the next one there is {found}. .*wevtutil epl"):
        list(read_events(p))


@pytest.mark.parametrize("missing", [1, 65536], ids=["one byte", "a whole chunk"])
def test_a_file_that_is_cut_off_is_refused(tmp_path, missing):
    p = outline(tmp_path / "e.evtx", [(1, 3), (4, 5)])
    p.write_bytes(p.read_bytes()[:-missing])
    with pytest.raises(DataLoadError, match="is cut off"):
        list(read_events(p))


@pytest.mark.parametrize("number", [1, 2, 3])
def test_a_chunk_in_use_that_was_wiped_is_noticed(tmp_path, number):
    p = outline(tmp_path / "e.evtx", [(1, 3), (4, 5), (6, 9)], spare=1)
    data = bytearray(p.read_bytes())
    at = 4096 + (number - 1) * 65536
    data[at : at + 65536] = bytes(65536)
    p.write_bytes(bytes(data))
    with pytest.raises(DataLoadError, match=f"chunk {number}, is damaged: its header"):
        list(read_events(p))


@pytest.mark.parametrize(
    ("at", "message"),
    [
        (50, "is damaged: the header of the file"),
        (4096 + 2, "chunk 1, is damaged: its header"),
        (4096 + 20, "chunk 1, is damaged: its header"),
        (4096 + 300, "chunk 1, is damaged: its header"),
        (4096 + 550, "chunk 1, is damaged: its records"),
        (4096 + 65536 + 550, "chunk 2, is damaged: its records"),
        (4096 + 2 * 65536 + 700, "chunk 3, is damaged: its header"),  # the spare chunk is not empty any more
    ],
)
def test_one_changed_byte_is_noticed(tmp_path, at, message):
    p = outline(tmp_path / "e.evtx", [(1, 3), (4, 5)], spare=1)
    data = bytearray(p.read_bytes())
    data[at] ^= 0xFF
    p.write_bytes(bytes(data))
    with pytest.raises(DataLoadError, match=message):
        list(read_events(p))

