"""Backstop reads files, and nothing else. No part of it, and no library below it, opens a connection."""

import json
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from backstop.cli import main
from backstop.readers import load_rule, read_events

MANIFEST = Path(__file__).parent.parent / "corpus" / "manifest.yml"

# Every package that a run of the corpus may load. Many more are installed, and some of them can talk to the web.
# setuptools is loaded by Python itself, in every environment that has it
MAY_LOAD = {"backstop-detect", "pysigma", "pyyaml", "google-re2", "evtx", "pyparsing", "typing-extensions", "setuptools"}
LOADED = """
import json, sys
from importlib.metadata import packages_distributions
from backstop.cli import main

code = main(["corpus", sys.argv[1]])
owners = packages_distributions()
loaded = {owner for name in list(sys.modules) for owner in owners.get(name.split(".")[0], [])}
print(json.dumps([code, sorted(loaded)]))
"""

TAGGED = """\
title: Whoami Started
tags:
    - attack.discovery
    - attack.t1033
logsource:
    category: process_creation
detection:
    selection:
        Image|endswith: '\\whoami.exe'
    condition: selection
"""


@pytest.fixture
def no_network(monkeypatch):
    """For the time of one test, every way of opening a connection ends the test."""

    def refuse(*args, **kwargs):
        raise AssertionError("something tried to open a connection")

    for name in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, name, refuse)


def test_the_fixture_notices_a_connection(no_network):
    with pytest.raises(AssertionError, match="tried to open a connection"):
        socket.create_connection(("example.org", 443))


def test_a_rule_with_attack_tags_is_loaded_without_a_connection(no_network, tmp_path):
    rule = tmp_path / "rule.yml"  # pySigma can fetch the names of the ATT&CK techniques from the web
    rule.write_text(TAGGED, encoding="utf-8")
    assert [str(tag) for tag in load_rule(rule).tags] == ["attack.discovery", "attack.t1033"]


def test_a_log_is_read_without_a_connection(no_network, tmp_path):
    log = tmp_path / "e.jsonl"
    log.write_text('{"Image": "http://example.org/whoami.exe"}\n', encoding="utf-8")
    assert len(list(read_events(log))) == 1


def test_the_whole_corpus_runs_without_a_connection(no_network, capsys):
    assert main(["corpus", str(MANIFEST)]) == 0


def test_a_run_of_the_corpus_loads_only_the_libraries_that_it_needs():
    command = [sys.executable, "-c", LOADED, str(MANIFEST)]  # a second Python, which has loaded nothing yet
    done = subprocess.run(command, capture_output=True, text=True, check=True)
    code, loaded = json.loads(done.stdout.splitlines()[-1])
    assert code == 0
    assert {name.lower().replace("_", "-") for name in loaded} <= MAY_LOAD
