import logging
from collections.abc import Iterator
from pathlib import Path

import pytest

WHOAMI_RULE = """\
title: Whoami Execution
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: 'whoami'
    condition: selection
"""


@pytest.fixture
def rule_file(tmp_path: Path) -> Path:
    p = tmp_path / "whoami.yml"
    p.write_text(WHOAMI_RULE, encoding="utf-8")
    return p


@pytest.fixture(autouse=True)
def logging_as_before() -> Iterator[None]:
    """main() sets logging up for the whole program. No test may leave that behind for the next one."""
    root = logging.getLogger()
    level = root.level
    yield
    for handler in root.handlers[:]:
        if type(handler) is logging.StreamHandler:  # the handler that basicConfig added
            root.removeHandler(handler)
    root.setLevel(level)
