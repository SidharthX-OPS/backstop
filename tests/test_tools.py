"""The tools of the build find out something in every run. Here is what they do when a server is in trouble."""

import importlib
import io
import urllib.error
import urllib.request
from http.client import IncompleteRead
from pathlib import Path

import pytest

from backstop.errors import DataLoadError

URL = "https://example.org/recording.zip"


@pytest.fixture
def recut(monkeypatch):
    monkeypatch.syspath_prepend(Path(__file__).parent.parent / "tools")
    return importlib.import_module("recut")


@pytest.fixture
def server(monkeypatch, recut):
    """A server that gives these answers, one after the other. Hands back how long the tool waited between them."""

    def start(*answers):
        left, waited = list(answers), []

        def ask(url, timeout):
            answer = left.pop(0)
            if isinstance(answer, int):
                raise urllib.error.HTTPError(url, answer, "Backend.max_conn reached", None, None)
            if isinstance(answer, Exception):
                raise answer
            return io.BytesIO(answer)

        monkeypatch.setattr(urllib.request, "urlopen", ask)
        monkeypatch.setattr(recut.time, "sleep", waited.append)
        return waited

    return start


def test_a_busy_server_is_asked_again(recut, server):
    waited = server(503, TimeoutError("timed out"), IncompleteRead(b"half"), b"all of it")
    assert recut.download(URL) == b"all of it" and waited == [5, 20, 60]


def test_a_server_that_stays_busy_is_no_answer(recut, server):
    waited = server(503, 503, 503, 503, b"too late")
    with pytest.raises(DataLoadError, match=r"recording\.zip can't be downloaded: HTTP Error 503"):
        recut.download(URL)
    assert waited == [5, 20, 60]


@pytest.mark.parametrize("code", [403, 404, 410])
def test_a_recording_that_is_gone_is_not_asked_for_again(recut, server, code):
    waited = server(code, b"never")
    with pytest.raises(DataLoadError, match=f"HTTP Error {code}"):
        recut.download(URL)
    assert waited == []


@pytest.mark.parametrize("answers", [[404], [b"another recording"]])
def test_no_recording_is_exit_code_2_and_never_a_wrong_log(recut, server, answers, tmp_path, monkeypatch, capsys):
    server(*answers)
    monkeypatch.setattr("sys.argv", ["recut.py", str(tmp_path)])
    assert recut.main() == 2
    assert capsys.readouterr().err.startswith("no answer: ")
