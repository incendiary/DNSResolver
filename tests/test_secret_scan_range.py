"""Runs the workflow's own scan-range script against throwaway repositories."""

import os
import subprocess
import textwrap
from pathlib import Path

import pytest

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/secret-scan.yml"
ZEROS = "0" * 40


def _script():
    step = WORKFLOW.read_text().split("id: scan-range", 1)[1]
    block = step.split("run: |\n", 1)[1].split("\n      - name:", 1)[0]
    return textwrap.dedent(block)


def _git(repo, *args):
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
    identity += ["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false"]
    result = subprocess.run(
        ["git", "-C", str(repo), *identity, *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _commit(repo, message):
    _git(repo, "commit", "--allow-empty", "-qm", message)
    return _git(repo, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path):
    """A clone whose origin/main holds one commit."""
    origin = tmp_path / "origin"
    origin.mkdir()
    _git(origin, "init", "-q", "-b", "main")
    _commit(origin, "first")
    _git(tmp_path, "clone", "-q", str(origin), "clone")
    return tmp_path / "clone"


def _range(repo, **event):
    output = repo.parent / "output"
    output.write_text("")
    env = {
        "PATH": os.environ["PATH"],
        "GITHUB_OUTPUT": str(output),
        "DEFAULT_BRANCH": "main",
        "BEFORE_SHA": "",
        "HEAD_SHA": "",
        "PR_BASE_SHA": "",
        "PR_HEAD_SHA": "",
        **event,
    }
    result = subprocess.run(
        ["bash", "-c", _script()], cwd=repo, env=env, capture_output=True, text=True
    )
    pairs = dict(line.split("=", 1) for line in output.read_text().splitlines())
    return result.returncode, pairs.get("base"), pairs.get("head")


def test_first_push_of_a_single_commit_scans_the_whole_history(repo):
    head = _git(repo, "rev-parse", "HEAD")
    assert _range(repo, EVENT_NAME="push", BEFORE_SHA=ZEROS, HEAD_SHA=head) == (
        0,
        "",
        head,
    )


def test_branch_with_no_common_history_scans_the_whole_history(repo):
    _git(repo, "checkout", "-q", "--orphan", "other")
    head = _commit(repo, "unrelated")
    assert _range(repo, EVENT_NAME="push", BEFORE_SHA=ZEROS, HEAD_SHA=head) == (
        0,
        "",
        head,
    )


def test_new_branch_scans_from_where_it_left_the_default_branch(repo):
    base = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", "-b", "feature")
    head = _commit(repo, "work")
    assert _range(repo, EVENT_NAME="push", BEFORE_SHA=ZEROS, HEAD_SHA=head) == (
        0,
        base,
        head,
    )


def test_ordinary_push_and_pull_request_ranges(repo):
    base = _git(repo, "rev-parse", "HEAD")
    head = _commit(repo, "work")
    push = _range(repo, EVENT_NAME="push", BEFORE_SHA=base, HEAD_SHA=head)
    pull = _range(repo, EVENT_NAME="pull_request", PR_BASE_SHA=base, PR_HEAD_SHA=head)
    assert push == pull == (0, base, head)


@pytest.mark.parametrize("event", ["pull_request", "push", "schedule"])
def test_a_range_that_would_scan_nothing_still_fails(repo, event):
    head = _git(repo, "rev-parse", "HEAD")
    code, _, _ = _range(
        repo,
        EVENT_NAME=event,
        BEFORE_SHA=head,
        HEAD_SHA=head,
        PR_BASE_SHA=head,
        PR_HEAD_SHA=head,
    )
    assert code != 0
