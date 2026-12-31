"""Checks that the README matches the tool."""

import re
import shlex
from pathlib import Path

from classes.config_resolver import ConfigResolver
from classes.run_summary import RunSummary

README = (Path(__file__).resolve().parents[1] / "README.md").read_text("utf-8")


def test_readme_states_the_python_minimum_and_terms_of_use():
    assert "Python 3.11 or later" in README
    assert "python3.12 -m venv" in README
    assert "authorised use only" in README.split("## Installation")[0].lower()
    assert "without warranty" in README


def test_every_resolver_command_parses():
    commands = re.findall(r"^python resolver\.py (?!<)(.+)$", README, re.MULTILINE)
    assert commands
    for command in commands:
        parser = ConfigResolver.__new__(ConfigResolver)
        parser._parse_args(shlex.split(command))


def test_sample_summary_lines_are_ones_the_tool_prints(capsys):
    from classes.records import Resolution

    records = [Resolution("a.example.com", ("192.0.2.1",), wildcard="WILDCARD")] * 2
    records += [Resolution("b.example.com", ("192.0.2.2",))] * 2
    RunSummary(records, "out").display(4, 0)
    printed = capsys.readouterr().out.splitlines()
    sample = README.split("reports the count separately:")[1].split("```")[1]
    assert set(sample.strip("\n").splitlines()) <= set(printed)
