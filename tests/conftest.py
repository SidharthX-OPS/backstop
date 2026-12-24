import logging
import os
import textwrap
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from hypothesis import settings
from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule

from backstop.regex import POLICY

settings.register_profile("ci", derandomize=True)  # on the build server, the same code gets the same examples
if os.environ.get("CI"):
    settings.load_profile("ci")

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


RULE_TOP = """\
title: Test Rule
logsource:
    category: process_creation
    product: windows
detection:
"""


@pytest.fixture
def make_rule() -> Callable[[str], SigmaRule]:
    """Hand a test a function that builds a rule from only its detection part."""

    def make(detection: str) -> SigmaRule:
        body = textwrap.indent(textwrap.dedent(detection).strip("\n"), "    ")
        return SigmaCollection.from_yaml(RULE_TOP + body + "\n", policy=POLICY).rules[0]

    return make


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
