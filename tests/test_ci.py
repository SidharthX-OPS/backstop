"""The build server runs what these files say. The tests hold what they may and may never say."""

import re
from pathlib import Path

import pytest

from backstop.readers import load_yaml

FOLDER = Path(__file__).parent.parent / ".github" / "workflows"
TEXT = {file.name: file.read_text(encoding="utf-8") for file in sorted(FOLDER.iterdir())}
ORDERS = {name: load_yaml(text) for name, text in TEXT.items()}


def steps(name):
    return [step for job in ORDERS[name]["jobs"].values() for step in job["steps"]]


@pytest.mark.parametrize("name", ORDERS)
def test_a_job_starts_on_a_push_or_a_pull_request_and_on_nothing_else(name):
    assert set(ORDERS[name][True]) <= {"push", "pull_request"}  # YAML reads the key `on` as the value true


@pytest.mark.parametrize("name", ORDERS)
def test_the_token_of_a_job_can_only_read_and_no_job_asks_for_a_secret(name):
    assert ORDERS[name]["permissions"] == {"contents": "read"}
    assert [job for job, orders in ORDERS[name]["jobs"].items() if "permissions" in orders] == []
    assert "secrets" not in TEXT[name]


@pytest.mark.parametrize("name", ORDERS)
def test_every_job_has_a_time_limit(name):
    assert all(job.get("timeout-minutes", 999) <= 15 for job in ORDERS[name]["jobs"].values())


@pytest.mark.parametrize("name", ORDERS)
def test_code_of_other_people_is_named_by_the_fingerprint_of_a_commit(name):
    used = [step["uses"] for step in steps(name) if "uses" in step]
    assert used and [use for use in used if not re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", use)] == []


@pytest.mark.parametrize("name", ORDERS)
def test_nothing_is_installed_that_the_lock_does_not_name(name):
    installs = [step["run"] for step in steps(name) if "pip install" in step.get("run", "")]
    assert installs and [run for run in installs if "--require-hashes" not in run and "--no-deps" not in run] == []
