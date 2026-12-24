"""Small .evtx files, written by hand. So the tests can hand files to the real library, and need nobody's recording.

The format: a header of 4,096 bytes, and then chunks of 65,536 bytes. A chunk has a header of 512 bytes, and records
behind it. A record holds one event in "binary XML": elements that open, hold a text or more elements, and close.
"""

import struct
import zlib

FIRST = 1  # the number of the first event of a new log
NO_EVENT_YET = (1, 2**64 - 1)  # what Windows writes into the first chunk of a new log, in place of (first, last)


def file_header(in_use, oldest=0):
    """The header of a file: how many chunks are in use, and which of them is the oldest."""
    head = bytearray(4096)
    struct.pack_into("<8sQ", head, 0, b"ElfFile\x00", oldest)
    struct.pack_into("<IHHHH", head, 32, 128, 1, 3, 4096, in_use)
    struct.pack_into("<I", head, 124, zlib.crc32(head[:120]))
    return bytes(head)


def finished(chunk, first, last, last_record=512):
    """Fill in the header of a chunk whose records are written: what it holds, where they end, and the checksums."""
    end = len(chunk)
    struct.pack_into("<8sQQQQ", chunk, 0, b"ElfChnk\x00", first, last, first, last)
    struct.pack_into("<IIII", chunk, 40, 128, last_record, end, zlib.crc32(chunk[512:end]))
    struct.pack_into("<I", chunk, 124, zlib.crc32(chunk[:120] + chunk[128:512]))
    return bytes(chunk) + bytes(65536 - end)


def outline(path, chunks, in_use=None, oldest=0, spare=0):
    """The outline of a file, checksums included. For each (first, last) there is one chunk whose header says that it
    holds the records first..last, and in the place of the records there are zeros. At the end there can be spare
    chunks, not used yet."""
    data = file_header(len(chunks) if in_use is None else in_use, oldest)
    for first, last in chunks:
        data += finished(bytearray(512 if (first, last) == NO_EVENT_YET else 600), first, last)
    path.write_bytes(data + bytes(65536 * spare))
    return path


def element(chunk, name, content):
    """Append one element to a chunk: its name, and in it a text, or more elements."""
    chunk += b"\x01"  # an element opens
    size_at = len(chunk)
    chunk += bytes(4)  # its size, which is filled in at the end
    chunk += struct.pack("<I", len(chunk) + 4)  # where its name stands: right here
    chunk += bytes(4) + struct.pack("<HH", 0, len(name)) + name.encode("utf-16-le") + bytes(2)
    chunk += b"\x02"  # the end of the tag that opens it
    if isinstance(content, dict):
        for inner, value in content.items():
            element(chunk, inner, value)
    elif content is not None:
        chunk += b"\x05\x01" + struct.pack("<H", len(content)) + content.encode("utf-16-le")
    chunk += b"\x04"  # the element closes
    struct.pack_into("<I", chunk, size_at, len(chunk) - size_at - 4)


def windows_log(path, *chunks):
    """A whole file. Each chunk is a list of events, and an event is a dict: {"System": {...}, "EventData": {...}}."""
    data = file_header(len(chunks))
    number = FIRST
    for events in chunks:
        chunk = bytearray(512)
        first = number
        for event in events:
            at = len(chunk)
            chunk += b"\x2a\x2a\x00\x00" + bytes(4) + struct.pack("<QQ", number, 133_000_000_000_000_000)
            chunk += b"\x0f\x01\x01\x00"  # the event begins
            element(chunk, "Event", event)
            chunk += bytes(1)  # and ends
            size = len(chunk) + 4 - at
            struct.pack_into("<I", chunk, at + 4, size)
            chunk += struct.pack("<I", size)
            number += 1
        data += finished(chunk, first, number - 1, last_record=at)
    path.write_bytes(data)
    return path


def process_start(image, **more):
    """An event of Sysmon: a process started."""
    system = {"EventID": "1", "Channel": "Microsoft-Windows-Sysmon/Operational"}
    return {"System": system, "EventData": {"Image": image, **more}}
