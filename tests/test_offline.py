"""Backstop reads files, and nothing else. No part of it, and no library below it, opens a connection."""

import socket

import pytest

from backstop.readers import load_rule, read_events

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
