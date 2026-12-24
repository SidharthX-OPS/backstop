"""The build server runs what these files say. The tests hold what they may and may never say. The GitHub Action runs on
the build servers of other people, so it has rules of its own."""

import os
import re
import subprocess
from pathlib import Path

import pytest

from backstop.readers import load_yaml

ROOT = Path(__file__).parent.parent
TEXT = {file.name: file.read_text(encoding="utf-8") for file in sorted((ROOT / ".github" / "workflows").iterdir())}
ORDERS = {name: load_yaml(text) for name, text in TEXT.items()}
ACTION = load_yaml((ROOT / "action.yml").read_text(encoding="utf-8"))
OWN = "./"  # the action of this repository
PINNED = r"[\w./-]+@[0-9a-f]{40}"


def steps(name):
    return [step for job in ORDERS[name]["jobs"].values() for step in job["steps"]]


def test_pull_requests_and_the_main_branch_are_tested_and_only_a_tag_starts_a_release():
    started = {name: orders[True] for name, orders in ORDERS.items()}  # YAML reads the key `on` as the value true
    assert started == {
        "ci.yml": {"pull_request": None, "push": {"branches": ["main"]}},
        "release.yml": {"push": {"tags": ["v[0-9]*"]}},
    }


@pytest.mark.parametrize("name", ORDERS)
def test_the_token_of_a_job_can_only_read_and_no_job_asks_for_a_secret(name):
    assert ORDERS[name]["permissions"] == {"contents": "read"}
    more = {job: orders["permissions"] for job, orders in ORDERS[name]["jobs"].items() if "permissions" in orders}
    asks = {"approval": {"actions": "read"}, "publish": {"id-token": "write"}}
    assert more == (asks if name == "release.yml" else {})
    assert "secrets" not in TEXT[name]


def test_the_job_that_can_publish_runs_no_code_of_ours_and_only_after_everything_else():
    build, publish = (ORDERS["release.yml"]["jobs"][name] for name in ("build", "publish"))
    assert publish["needs"] == ["approval", "build"] and publish["environment"]["name"] == "pypi"
    assert [step["uses"].split("@")[0] for step in publish["steps"]] == [
        "actions/download-artifact",
        "pypa/gh-action-pypi-publish",
    ]
    runs = [step["run"].removeprefix("python ") for step in build["steps"] if "run" in step][2:]
    tried = ["tools/package.py build dist", "tools/package.py try dist"]
    assert runs == ['tools/package.py check "$GITHUB_REF_NAME"', "-m pytest -q", *tried]


# what GitHub says about the environment: the kinds of its rules, and nothing if there is no environment
@pytest.mark.skipif(os.name == "nt", reason="the job runs on Linux")
@pytest.mark.parametrize("rules", ["", "branch_policy", "wait_timer branch_policy", "wait_timer required_reviewers"])
def test_a_release_stops_when_nobody_has_to_approve_it(rules, tmp_path):
    [step] = ORDERS["release.yml"]["jobs"]["approval"]["steps"]
    asked = "api repos/me/mine/environments/pypi --jq .protection_rules[].type"
    gh = tmp_path / "gh"
    gh.write_text(f'#!/bin/sh\n[ "$*" = "{asked}" ] && [ -n "{rules}" ] && printf "%s\\n" {rules}\n', encoding="utf-8")
    gh.chmod(0o755)
    here = {"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}", "GITHUB_REPOSITORY": "me/mine"}
    done = subprocess.run(["/bin/bash", "-e", "-c", step["run"]], env=here, capture_output=True, text=True, check=False)
    if "required_reviewers" in rules:
        assert (done.returncode, done.stdout) == (0, "required_reviewers\n")
    else:
        assert done.returncode == 1 and done.stdout.startswith("::error::Nobody has to approve this release. ")


@pytest.mark.parametrize("name", ORDERS)
def test_every_job_has_a_time_limit(name):
    assert all(job.get("timeout-minutes", 999) <= 15 for job in ORDERS[name]["jobs"].values())


@pytest.mark.parametrize("name", ORDERS)
def test_code_of_other_people_is_named_by_the_fingerprint_of_a_commit(name):
    used = [step["uses"] for step in steps(name) if "uses" in step]
    assert used and [use for use in used if use != OWN and not re.fullmatch(PINNED, use)] == []


@pytest.mark.parametrize("name", ORDERS)
def test_nothing_is_installed_that_the_lock_does_not_name(name):
    installs = [step["run"] for step in steps(name) if "pip install" in step.get("run", "")]
    assert installs and [run for run in installs if "--require-hashes" not in run and "--no-deps" not in run] == []


def test_the_action_guards_this_repository_on_every_pull_request():
    jobs = [job for name in ORDERS for job in ORDERS[name]["jobs"].values()]
    [job] = [job for job in jobs if any(step.get("uses") == OWN for step in job["steps"])]
    [checkout, action] = job["steps"]
    assert checkout["with"] == {"persist-credentials": False, "fetch-depth": 2} and set(action) == {"uses"}
    assert "if" not in job and "continue-on-error" not in job
    assert ACTION["inputs"]["manifest"]["default"] == "corpus/manifest.yml"


# ---- the GitHub Action ---------------------------------------------------------------------------------------------
RUNS = [step["run"] for step in ACTION["runs"]["steps"] if "run" in step]


def test_the_action_names_the_code_of_other_people_by_the_fingerprint_of_a_commit():
    used = [step["uses"] for step in ACTION["runs"]["steps"] if "uses" in step]
    assert len(used) == 1 and re.fullmatch(PINNED, used[0])
    assert used[0] in {step.get("uses") for step in steps("ci.yml")}  # and it is the one that the build uses as well


def test_the_action_installs_only_what_its_lock_names():
    [install] = [run for run in RUNS if "pip install" in run]
    assert '--require-hashes -r "$GITHUB_ACTION_PATH/requirements-run.lock"' in install
    assert "--only-binary :all:" in install  # building a package would run its code


def test_the_action_never_lets_python_look_into_the_folder_of_the_pull_request():
    assert len(RUNS) == 2 and all(run.count("$PYTHON") == 1 and run.startswith('"$PYTHON" -I ') for run in RUNS)


def test_no_text_from_outside_becomes_part_of_a_command_of_the_action():
    assert [run for run in RUNS if "${{" in run] == []  # GitHub would paste it in before the shell reads the command
    assert [run for run in RUNS if re.search(r'(?<!")\$\w', run)] == []  # and the shell would split it at a blank


def test_the_action_leaves_the_python_of_the_job_alone():
    [python] = [step for step in ACTION["runs"]["steps"] if "uses" in step]
    assert python["with"]["update-environment"] is False
