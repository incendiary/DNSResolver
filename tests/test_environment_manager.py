"""
Tests for EnvironmentManager.

Constructing EnvironmentManager parses CLI args via ConfigResolver (argparse
reading sys.argv) and reads config.json, then calls fetch_external_ip() to
hit https://ifconfig.io/ip over the network. To keep this hermetic we patch
sys.argv (as tests/test_config_resolver.py does) and patch
classes.environment_manager.fetch_external_ip so no real HTTP call is made.

Methods that don't require a live object (is_valid_domain, clean_domains)
are exercised directly on the class/instance without full construction.
"""

import io
import json
from unittest.mock import MagicMock, patch

import pytest

from classes.environment_manager import EnvironmentManager, fetch_external_ip

# ---------------------------------------------------------------------------
# is_valid_domain
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "domain,expected",
    [
        ("a.example.com", True),
        ("not_a_domain", False),
        ("123", False),
        ("", False),
        ("-lead.com", False),
        ("a" * 64 + ".com", False),  # label over 63 chars
    ],
)
def test_is_valid_domain(domain, expected):
    assert EnvironmentManager.is_valid_domain(domain) is expected


# ---------------------------------------------------------------------------
# clean_domains
# ---------------------------------------------------------------------------


def test_clean_domains_filters_blanks_and_invalids():
    mgr = EnvironmentManager.__new__(EnvironmentManager)
    domains = ["a.example.com", "", "not_a_domain", "b.example.org", None, "123"]
    result = mgr.clean_domains(domains)
    assert result == ["a.example.com", "b.example.org"]


# ---------------------------------------------------------------------------
# load_patterns
# ---------------------------------------------------------------------------


def test_load_patterns_valid_config(tmp_path):
    config = {"domain_categorisation": {"github": {"regex": r"\.github\.io\."}}}
    config_file = tmp_path / "config.json"
    config_file.write_text(json.dumps(config))

    mgr = EnvironmentManager.__new__(EnvironmentManager)
    mgr._config_file = str(config_file)
    mgr.load_patterns()

    assert mgr.patterns == {"github": {"regex": r"\.github\.io\."}}


def test_load_patterns_missing_file(tmp_path):
    mgr = EnvironmentManager.__new__(EnvironmentManager)
    mgr._config_file = str(tmp_path / "nonexistent.json")
    mgr.load_patterns()

    assert mgr.patterns == {}


def test_load_patterns_malformed_json(tmp_path):
    config_file = tmp_path / "config.json"
    config_file.write_text("{not valid json")

    mgr = EnvironmentManager.__new__(EnvironmentManager)
    mgr._config_file = str(config_file)
    mgr.load_patterns()

    assert mgr.patterns == {}


# ---------------------------------------------------------------------------
# set_domains
# ---------------------------------------------------------------------------


def test_set_domains_reads_and_dedupes_and_validates(tmp_path):
    domains_file = tmp_path / "domains.txt"
    domains_file.write_text(
        "b.example.org\n"
        "a.example.com\n"
        "b.example.org\n"  # duplicate
        "not_a_domain\n"  # invalid
        "\n"  # blank
    )

    mgr = EnvironmentManager.__new__(EnvironmentManager)
    mgr.domains_file = str(domains_file)
    mgr.set_domains()

    assert mgr.domains == ["b.example.org", "a.example.com"]  # first-seen order


# ---------------------------------------------------------------------------
# Full construction, hermetic
# ---------------------------------------------------------------------------


def _construct_with(tmp_path, extra_argv):
    """Build an EnvironmentManager; the caller patches fetch_external_ip."""
    domains_file = tmp_path / "domains.txt"
    domains_file.write_text("a.example.com\n")

    config = {
        "config": {
            "output_dir": str(tmp_path / "output"),
            "max_threads": 2,
            "timeout": 1,
            "retries": 1,
        },
        "domain_categorisation": {},
    }
    config_file = tmp_path / "config.json"
    config_file.write_text(json.dumps(config))

    fake_argv = ["resolver.py", str(domains_file), "--config-file", str(config_file)]
    fake_argv += extra_argv or []

    with patch("sys.argv", fake_argv):
        return EnvironmentManager()


def _construct(tmp_path, extra_argv=None):
    with patch(
        "classes.environment_manager.fetch_external_ip", return_value="203.0.113.5"
    ):
        return _construct_with(tmp_path, extra_argv)


def test_construction_uses_mocked_external_ip_no_network(tmp_path):
    mgr = _construct(tmp_path, ["--record-external-ip"])
    assert mgr.environment_info["external_ip"] == "203.0.113.5"
    assert isinstance(mgr.environment_info["run_in_docker"], bool)


def test_external_ip_is_not_looked_up_by_default(tmp_path):
    with patch("classes.environment_manager.fetch_external_ip") as fetch:
        mgr = _construct_with(tmp_path, [])
    fetch.assert_not_called()
    assert mgr.environment_info["external_ip"] is None
    saved = json.loads(open(mgr.output_files["standard"]["environment"]).read())
    assert saved["external_ip"] is None


def test_external_ip_is_looked_up_when_recorded(tmp_path):
    with patch(
        "classes.environment_manager.fetch_external_ip", return_value="203.0.113.5"
    ) as fetch:
        mgr = _construct_with(tmp_path, ["--record-external-ip"])
    fetch.assert_called_once_with()
    assert mgr.environment_info["external_ip"] == "203.0.113.5"


def test_external_ip_can_be_enabled_from_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("DNSRESOLVER_RECORD_EXTERNAL_IP", "yes")
    with patch(
        "classes.environment_manager.fetch_external_ip", return_value="203.0.113.5"
    ):
        mgr = _construct_with(tmp_path, [])
    assert mgr.environment_info["external_ip"] == "203.0.113.5"


def test_construction_populates_patterns_and_config(tmp_path):
    mgr = _construct(tmp_path)
    assert mgr.patterns == {}
    assert mgr._csp_written == set()
    assert mgr.max_threads == 2
    assert mgr.timeout == 1
    assert mgr.retries == 1


def test_fetch_external_ip_returns_stripped_body():
    response = MagicMock()
    response.read.return_value = b"203.0.113.5\n"
    response.__enter__.return_value = response
    with patch("classes.environment_manager.urlopen", return_value=response):
        assert fetch_external_ip() == "203.0.113.5"


def test_fetch_external_ip_error_text_is_preserved():
    with patch("classes.environment_manager.urlopen", side_effect=OSError("boom")):
        assert fetch_external_ip() == (
            "An error occurred while trying to retrieve the external ip: boom"
        )


def test_set_domains_normalises_and_reports_skipped_lines(tmp_path, capsys):
    domains_file = tmp_path / "domains.txt"
    domains_file.write_text(
        "\ufeffBOM.example.com\n"
        "_dmarc.example.com\n"
        "my_app.example.com\n"
        "api.example.com.\n"
        "  spaced.example.com \n"
        "API.example.com\n"  # same name as the dotted line
        "\n"
        "   \n"
        "b\u00fccher.example.com\n"  # non-ASCII: skipped, but counted
        "not a domain\n",
        encoding="utf-8",
    )
    mgr = EnvironmentManager.__new__(EnvironmentManager)
    mgr.domains_file = str(domains_file)
    mgr.set_domains()

    assert mgr.domains == [
        "bom.example.com",
        "_dmarc.example.com",
        "my_app.example.com",
        "api.example.com",
        "spaced.example.com",
    ]
    assert "Skipped 2 invalid line(s)" in capsys.readouterr().err


def test_start_up_survives_a_stdout_that_cannot_print_the_banner(tmp_path, monkeypatch):
    stdout = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    monkeypatch.setattr("sys.stdout", stdout)
    domains = tmp_path / "domains.txt"
    domains.write_text("example.com\n")
    EnvironmentManager(argv=[str(domains), "-o", str(tmp_path / "out"), "-v"])
    stdout.flush()
    assert b"Effective Configuration:" in stdout.buffer.getvalue()
