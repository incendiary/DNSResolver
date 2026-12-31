"""Runs helper/crtsh_domains.sh against a stub curl; crt.sh is never contacted."""

import json
import os
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "helper" / "crtsh_domains.sh"


def _run(tmp_path, *replies):
    """Run the helper with a curl that returns one reply per attempt."""
    for number, reply in enumerate(replies, 1):
        (tmp_path / f"reply{number}").write_text(reply)
    stubs = {
        "curl": 'echo x >> "$STUB/calls"; cat "$STUB/reply$(wc -l < "$STUB/calls" | tr -d " ")"',
        "sleep": "exit 0",
    }
    for name, body in stubs.items():
        stub = tmp_path / name
        stub.write_text(f"#!/bin/sh\n{body}\n")
        stub.chmod(0o755)
    env = {"PATH": f"{tmp_path}:{os.environ['PATH']}", "STUB": str(tmp_path)}
    return subprocess.run(
        ["bash", str(SCRIPT), "example.com"], env=env, capture_output=True, text=True
    )


def _reply(*names):
    return json.dumps([{"name_value": "\n".join(names)}])


def test_a_cut_off_reply_is_retried(tmp_path):
    result = _run(tmp_path, '[{"name_value": "a.exa', _reply("a.example.com"))
    assert (result.returncode, result.stdout) == (0, "a.example.com\n")


def test_three_cut_off_replies_fail_without_a_traceback(tmp_path):
    result = _run(tmp_path, "[{", "[{", "[{")
    assert result.returncode == 1
    assert result.stdout == ""
    assert "Traceback" not in result.stderr
    assert "did not return JSON" in result.stderr


def test_underscore_and_punycode_names_are_kept(tmp_path):
    names = ["_sip.example.com", "a.example.xn--p1ai", "*.example.com"]
    result = _run(tmp_path, _reply(*names, "test intermediate - example.com"))
    assert result.stdout.splitlines() == [
        "_sip.example.com",
        "a.example.xn--p1ai",
        "example.com",
    ]
