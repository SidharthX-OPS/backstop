"""Cut every log of the corpus out of its public recording again, and compare it with the one that is committed.

usage: python tools/recut.py DOWNLOADS [--write]

corpus/sources.yml says for each log which recording it comes from, what the fingerprint of that recording is, and
which events were taken. This script fetches the recordings into the folder DOWNLOADS, and uses what is there already.

- A recording that can't be downloaded, or has another fingerprint, is exit code 2: there is no answer.
- A log that differs in one byte from what the recording gives is exit code 1. With --write it is written instead.
- On a recording of normal activity, no rule of the corpus may fire: on all of it, not only on the events that were cut.
"""

import hashlib
import json
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from http.client import HTTPException
from pathlib import Path
from typing import Any

from backstop.engine import count_matches
from backstop.errors import BackstopError, DataLoadError
from backstop.readers import load_rule, load_yaml, read_events
from backstop.seed import pick

CORPUS = Path(__file__).parent.parent / "corpus"
WAITS = (5, 20, 60)  # seconds before the second, the third and the last try
BUSY = (429, 500, 502, 503, 504)  # a server says so when it is worth asking again


def download(url: str) -> bytes:
    """What lies behind an address. If the server is busy or the line breaks, it is asked again."""
    for wait in (*WAITS, None):
        try:
            with urllib.request.urlopen(url, timeout=120) as answer:  # noqa: S310 - https, as fetch checks
                return answer.read()
        except (OSError, HTTPException) as e:
            for_good = isinstance(e, urllib.error.HTTPError) and e.code not in BUSY
            if for_good or wait is None:
                raise DataLoadError(f"{url} can't be downloaded: {e}") from e
            print(f"{url}: {e}. The next try is in {wait} seconds", file=sys.stderr)
            time.sleep(wait)


def fetch(url: str, sha256: str, folder: Path) -> Path:
    """The file behind an address, on this disk, with the fingerprint that was written down for it."""
    if not url.startswith("https://"):
        raise DataLoadError(f"not an https address: {url}")
    p = folder / f"{sha256[:12]}-{url.rsplit('/', 1)[1]}"
    if not p.exists():
        p.write_bytes(download(url))
    found = hashlib.sha256(p.read_bytes()).hexdigest()
    if found != sha256:
        raise DataLoadError(f"{p} has the fingerprint {found}, and corpus/sources.yml names {sha256}")
    return p


def unpack(archive: Path, name: str, folder: Path) -> Path:
    """One file out of an archive. Nothing else is unpacked, and the name in the archive decides no path."""
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as z:
            data = z.read(name)
    else:
        with tarfile.open(archive) as t:
            data = t.extractfile(name).read()
    ending = ".evtx" if name.endswith(".evtx") else ".jsonl"  # the recordings that end in .json hold lines of JSON
    p = folder / f"recording{ending}"
    p.write_bytes(data)
    return p


def fires_nowhere(recording: Path) -> bool:
    """Does every rule of the corpus stay silent on the whole recording?"""
    silent = True
    for rule_file in sorted((CORPUS / "rules").glob("*.yml")):
        matched, total = count_matches(load_rule(rule_file), read_events(recording))
        print(f"  {rule_file.name}: {matched} of {total:,} events in the whole recording")
        silent = silent and matched == 0 and total > 0
    return silent


def recut(source: dict[str, Any], downloads: Path, write: bool) -> bool:
    """Is the log as it was cut? Prints one line about it."""
    log = CORPUS / source["log"]
    archive = fetch(source["url"], source["sha256"], downloads)
    with tempfile.TemporaryDirectory() as folder:
        recording = unpack(archive, source["file"], Path(folder))
        events = pick(read_events(recording), source["events"])
        lines = "".join(json.dumps(event, ensure_ascii=False) + "\n" for event in events).encode("utf-8")
        if write:
            log.write_bytes(lines)
        same = log.exists() and log.read_bytes() == lines
        print(f"{source['log']}: {len(events)} events, {'as committed' if same else 'NOT AS COMMITTED'}")
        return same and (not source.get("normal") or fires_nowhere(recording))


def main() -> int:
    words = sys.argv[1:]
    write = "--write" in words
    folders = [word for word in words if word != "--write"]
    if len(folders) != 1 or not Path(folders[0]).is_dir():
        print(__doc__, file=sys.stderr)
        return 2
    try:
        sources = load_yaml((CORPUS / "sources.yml").read_text(encoding="utf-8"))["logs"]
        wrong = [source["log"] for source in sources if not recut(source, Path(folders[0]), write)]
    except BackstopError as e:
        print(f"no answer: {e}", file=sys.stderr)
        return 2
    print(f"{len(sources) - len(wrong)} of {len(sources)} logs are as their recordings give them")
    return 1 if wrong or not sources else 0


if __name__ == "__main__":
    sys.exit(main())
