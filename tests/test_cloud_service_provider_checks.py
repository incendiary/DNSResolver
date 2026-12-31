"""
Tests for cloud_service_provider_checks.

This module is pure Python (ipaddress + file I/O) so it's very testable.
`tmp_path` is a built-in pytest fixture that provides a fresh temporary
directory for each test — perfect for functions that write output files.
"""

import ipaddress
import random

import pytest

from classes.allocator_contract import publish_allocator_targets
from classes.custom_exceptions import OutputWriteError
from classes.domain_processing_context import DomainProcessingContext
from imports.cloud_service_provider_checks import (
    matching_prefixes,
    perform_csp_checks,
    prefix_index,
)
from tests.conftest import make_catalogue

# ---------------------------------------------------------------------------
# Fixture: a domain context pre-loaded with test IP ranges
# ---------------------------------------------------------------------------


@pytest.fixture
def ctx(mock_env_manager, catalogues):
    context = DomainProcessingContext(mock_env_manager, catalogues)
    context.set_domain("example.com")
    return context


# ---------------------------------------------------------------------------
# prefix matching
# ---------------------------------------------------------------------------


def _matches(cidrs, ip):
    cats = {"aws": make_catalogue("aws", cidrs)}
    index = prefix_index(cats, lambda message: None)
    return matching_prefixes(index, "aws", ipaddress.ip_address(ip))


def test_match_keeps_every_overlapping_prefix():
    cidrs = ["192.0.2.0/24", "192.0.2.0/25"]
    assert _matches(cidrs, "192.0.2.10") == set(cidrs)


def test_an_invalid_range_is_logged_and_skipped():
    messages = []
    cats = {"aws": make_catalogue("aws", ["not-a-valid-cidr", "192.0.2.0/24"])}
    index = prefix_index(cats, messages.append)
    address = ipaddress.ip_address("192.0.2.1")
    assert matching_prefixes(index, "aws", address) == {"192.0.2.0/24"}
    assert len(messages) == 1


# ---------------------------------------------------------------------------
# perform_csp_checks  (end-to-end through the module)
# ---------------------------------------------------------------------------


def test_perform_csp_checks_matches_gcp_ip(tmp_path, mock_env_manager, ctx):
    csp_file = tmp_path / "csp.txt"
    csp_file.touch()
    mock_env_manager.output_files = {
        "standard": {
            "csp": str(csp_file),
        }
    }

    result = perform_csp_checks(ctx, mock_env_manager, ["34.1.2.3"])

    assert result is True
    assert "example.com" in csp_file.read_text()


def test_perform_csp_checks_no_match_returns_false(tmp_path, mock_env_manager, ctx):
    csp_file = tmp_path / "csp.txt"
    csp_file.touch()
    mock_env_manager.output_files = {
        "standard": {
            "csp": str(csp_file),
        }
    }

    result = perform_csp_checks(
        ctx, mock_env_manager, ["192.0.2.1"]
    )  # TEST-NET, no match

    assert result is False


def test_perform_csp_checks_dedupes_across_calls_on_same_env_manager(tmp_path, ctx):
    """The run-scoped written-lines set must live on env_manager and persist
    across multiple perform_csp_checks calls (one per domain in a real run),
    so the same match for the same domain is only written once."""

    class RealishEnvManager:
        """A plain object (not a MagicMock), so a missing attribute raises
        instead of being auto-created. It sets _csp_written the way
        EnvironmentManager.__init__ does."""

        def __init__(self, output_files):
            self.output_files = output_files
            self.records = []
            self._csp_written = set()

    csp_file = tmp_path / "csp.txt"
    csp_file.touch()
    env_manager = RealishEnvManager({"standard": {"csp": str(csp_file)}})

    first = perform_csp_checks(ctx, env_manager, ["34.1.2.3"])
    second = perform_csp_checks(ctx, env_manager, ["34.1.2.3"])

    assert first is True
    assert second is False  # same domain + same match already logged
    lines = [ln for ln in csp_file.read_text().splitlines() if ln]
    assert len(lines) == 1
    assert [r.pipe() for r in env_manager.records] == lines


# ---------------------------------------------------------------------------
# writing  (uses tmp_path for real file I/O)
# ---------------------------------------------------------------------------


def test_output_file_is_only_appended_to(tmp_path, mock_env_manager, ctx, monkeypatch):
    real_open = open

    def guarded_open(file, mode="r", *args, **kwargs):
        assert mode == "a", "the output file must not be read back"
        return real_open(file, mode, *args, **kwargs)

    mock_env_manager.output_files = {"standard": {"csp": str(tmp_path / "csp.txt")}}
    monkeypatch.setattr("builtins.open", guarded_open)

    assert perform_csp_checks(ctx, mock_env_manager, ["34.1.2.3"])


def test_write_failure_raises_explicit_output_error(
    tmp_path, mock_env_manager, ctx, monkeypatch
):
    def fail_open(*args, **kwargs):
        raise OSError("disk full")

    mock_env_manager.output_files = {"standard": {"csp": str(tmp_path / "csp.txt")}}
    monkeypatch.setattr("builtins.open", fail_open)

    with pytest.raises(OutputWriteError, match="Failed to write CSP attribution"):
        perform_csp_checks(ctx, mock_env_manager, ["34.1.2.3"])


def test_every_prefix_and_service_is_written(tmp_path, mock_env_manager):
    csp = {
        "aws": make_catalogue(
            "aws",
            ipv4=["192.0.2.0/24", "192.0.2.0/25"],
            metadata={
                "192.0.2.0/24": [
                    ("ap-southeast-1", "AMAZON", "ap-southeast-1"),
                    ("ap-southeast-1", "EC2", "ap-southeast-1"),
                ],
                "192.0.2.0/25": [("ap-southeast-1", "EC2", "ap-southeast-1")],
            },
        )
    }
    context = DomainProcessingContext(mock_env_manager, csp)
    context.set_domain("api.example.com")
    output = tmp_path / "csp.txt"
    mock_env_manager.output_files = {"standard": {"csp": str(output)}}
    wrote = perform_csp_checks(context, mock_env_manager, ["192.0.2.10"])
    assert wrote is True
    assert output.read_text().splitlines() == [
        "api.example.com|192.0.2.10|aws|ap-southeast-1|AMAZON|192.0.2.0/24|ap-southeast-1",
        "api.example.com|192.0.2.10|aws|ap-southeast-1|EC2|192.0.2.0/24|ap-southeast-1",
        "api.example.com|192.0.2.10|aws|ap-southeast-1|EC2|192.0.2.0/25|ap-southeast-1",
    ]

    targets = publish_allocator_targets(mock_env_manager.records, tmp_path)
    assert targets[0]["services"] == ["AMAZON", "EC2"]
    assert targets[0]["prefixes"] == ["192.0.2.0/24", "192.0.2.0/25"]


def test_handoff_record_carries_region_and_service_end_to_end(
    tmp_path, mock_env_manager, ctx
):
    """
    The whole point of the CSP output: a downstream tool must be able to read
    where an address is allocated from and what it belongs to, without going
    back to the provider's range files.
    """
    out_file = tmp_path / "csp.txt"
    out_file.touch()
    mock_env_manager.output_files = {"standard": {"csp": str(out_file)}}

    # 3.1.2.3 falls in AWS 3.0.0.0/8, published as eu-west-2 / EC2 in conftest.
    perform_csp_checks(ctx, mock_env_manager, ["3.1.2.3"])

    line = out_file.read_text().strip()
    assert line == "example.com|3.1.2.3|aws|eu-west-2|EC2|3.0.0.0/8|eu-west-2"

    domain, ip, provider, region, service, prefix, border = line.split("|")
    assert (provider, region, service) == ("aws", "eu-west-2", "EC2")
    # The border group is the boundary an Elastic IP is allocated from.
    assert border == "eu-west-2"


def test_each_matched_address_gets_its_own_record(tmp_path, mock_env_manager, ctx):
    """
    One line per address, not one line per domain with a list. Addresses in the
    same provider can sit in different regions, and a consumer acts per address.
    """
    out_file = tmp_path / "csp.txt"
    out_file.touch()
    mock_env_manager.output_files = {"standard": {"csp": str(out_file)}}

    # 3.x -> eu-west-2/EC2, 52.x -> us-east-1/AMAZON (both AWS, different regions)
    perform_csp_checks(ctx, mock_env_manager, ["3.1.2.3", "52.1.2.3"])

    lines = sorted(ln for ln in out_file.read_text().splitlines() if ln)
    assert lines == [
        "example.com|3.1.2.3|aws|eu-west-2|EC2|3.0.0.0/8|eu-west-2",
        "example.com|52.1.2.3|aws|us-east-1|AMAZON|52.0.0.0/8|us-east-1",
    ]


# ---------------------------------------------------------------------------
# Wildcard resolutions in cloud space
#
# A catch-all address belongs to the hosting platform and is in active use, so
# it is the opposite of a claimable target. Unmarked, a single wildcarded zone
# emits one cloud record per enumerated subdomain and buries the real findings.
# ---------------------------------------------------------------------------


def test_wildcard_cloud_match_is_marked(tmp_path, mock_env_manager, ctx):
    out_file = tmp_path / "csp.txt"
    out_file.touch()
    mock_env_manager.output_files = {"standard": {"csp": str(out_file)}}

    perform_csp_checks(ctx, mock_env_manager, ["3.1.2.3"], wildcard_verdict="WILDCARD")

    line = out_file.read_text().strip()
    assert line.startswith("WILDCARD|")
    # The record is still complete — marked, not degraded.
    assert line == "WILDCARD|example.com|3.1.2.3|aws|eu-west-2|EC2|3.0.0.0/8|eu-west-2"


def test_ordinary_cloud_match_is_not_marked(tmp_path, mock_env_manager, ctx):
    """A real host's cloud match must keep its existing shape."""
    out_file = tmp_path / "csp.txt"
    out_file.touch()
    mock_env_manager.output_files = {"standard": {"csp": str(out_file)}}

    perform_csp_checks(ctx, mock_env_manager, ["3.1.2.3"], wildcard_verdict=None)

    assert not out_file.read_text().startswith("WILDCARD|")


def test_wildcard_defaults_to_false_for_existing_callers(
    tmp_path, mock_env_manager, ctx
):
    """Omitting the flag must not silently mark everything as a wildcard."""
    out_file = tmp_path / "csp.txt"
    out_file.touch()
    mock_env_manager.output_files = {"standard": {"csp": str(out_file)}}

    perform_csp_checks(ctx, mock_env_manager, ["3.1.2.3"])

    assert not out_file.read_text().startswith("WILDCARD|")


def test_catch_all_zone_cloud_match_is_marked_distinctly(
    tmp_path, mock_env_manager, ctx
):
    """
    An address in a zone that answers for anything cannot be attributed to the
    domain rather than the platform, even when the probe did not sample it. It
    is marked so a consumer can tell it apart from a confirmed catch-all.
    """
    out_file = tmp_path / "csp.txt"
    out_file.touch()
    mock_env_manager.output_files = {"standard": {"csp": str(out_file)}}

    perform_csp_checks(
        ctx, mock_env_manager, ["3.1.2.3"], wildcard_verdict="WILDCARD_ZONE"
    )

    assert out_file.read_text().startswith("WILDCARD_ZONE|example.com|3.1.2.3|aws|")


# ---------------------------------------------------------------------------
# attribution
# ---------------------------------------------------------------------------


def test_unpublished_prefix_reads_unknown(tmp_path, mock_env_manager):
    cats = {"gcp": make_catalogue("gcp", ["203.0.113.0/24"])}
    context = DomainProcessingContext(mock_env_manager, cats)
    context.set_domain("example.com")
    assert _checks(tmp_path, mock_env_manager, context, ["203.0.113.5"]) == (
        "example.com|203.0.113.5|gcp|unknown|unknown|203.0.113.0/24|unknown\n"
    )


def test_overlapping_providers_are_written_in_catalogue_order(
    tmp_path, mock_env_manager
):
    """An address published by two providers yields records in dict order."""
    shared = "192.0.2.0/24"
    cats = {
        name: make_catalogue(name, [shared], metadata={shared: [("r", "S", "b")]})
        for name in ("gcp", "aws", "azure")
    }
    context = DomainProcessingContext(mock_env_manager, cats)
    context.set_domain("example.com")
    out_file = tmp_path / "csp.txt"
    out_file.touch()
    mock_env_manager.output_files = {"standard": {"csp": str(out_file)}}

    perform_csp_checks(context, mock_env_manager, ["192.0.2.1"])

    providers = [line.split("|")[2] for line in out_file.read_text().splitlines()]
    assert providers == ["gcp", "aws", "azure"]


# ---------------------------------------------------------------------------
# per-run index
# ---------------------------------------------------------------------------


def _checks(tmp_path, env, context, ips):
    csp_file = tmp_path / f"csp{id(context)}.txt"
    csp_file.touch()
    env.output_files = {"standard": {"csp": str(csp_file)}}
    perform_csp_checks(context, env, ips)
    return csp_file.read_text()


def test_index_does_not_leak_between_catalogues(tmp_path, mock_env_manager):
    one = {"aws": make_catalogue("aws", ["192.0.2.0/24"])}
    two = {"aws": make_catalogue("aws", ["198.51.100.0/24"])}
    for catalogues, expected in ((one, True), (two, False)):
        context = DomainProcessingContext(mock_env_manager, catalogues)
        context.set_domain("example.com")
        mock_env_manager._csp_written = set()
        output = _checks(tmp_path, mock_env_manager, context, ["192.0.2.1"])
        assert bool(output) is expected


# ---------------------------------------------------------------------------
# indexed matcher versus the original linear scan (the oracle)
# ---------------------------------------------------------------------------


def linear_match(ip_obj, vendor_ips_context):
    """The original scan: every prefix of every vendor, in list order."""
    found = {vendor: set() for vendor in vendor_ips_context}
    for vendor, ips in vendor_ips_context.items():
        for ip_range in ips:
            try:
                network = ipaddress.ip_network(ip_range)
            except ValueError:
                continue
            if ip_obj in network:
                found[vendor].add(ip_range)
    return found


def _random_catalogue(rng, version, size):
    """Prefixes inside a small space, so they nest, repeat and collide."""
    bits = 32 if version == 4 else 128
    net_class = ipaddress.IPv4Network if version == 4 else ipaddress.IPv6Network
    base = 0xC0000200 if version == 4 else 0x20010DB8 << 96
    span = 12 if version == 4 else 16
    pool = []
    for _ in range(size):
        length = rng.randint(bits - span, bits)
        value = base | rng.getrandbits(span)
        pool.append(net_class((value, length), strict=False))
    return pool, base, span


@pytest.mark.parametrize("version", [4, 6])
def test_indexed_matcher_equals_linear_scan(version):
    rng = random.Random(1500 + version)
    pool, base, span = _random_catalogue(rng, version, 400)
    cidrs = [str(n) for n in pool]
    vendor_ips = {
        "gcp": cidrs[:250],
        "aws": cidrs[100:350] + cidrs[:20],  # CIDRs repeated across providers
        "azure": cidrs[300:] + ["not-a-valid-cidr"],
    }
    addresses = [pool[rng.randrange(len(pool))][0] for _ in range(300)]
    addresses += [
        str(ipaddress.ip_address(base | rng.getrandbits(span))) for _ in range(300)
    ]
    addresses += ["8.8.8.8" if version == 4 else "fc00::1"]
    cats = {name: make_catalogue(name, ips) for name, ips in vendor_ips.items()}
    index = prefix_index(cats, lambda message: None)
    nested = 0
    for ip in addresses:
        address = ipaddress.ip_address(str(ip))
        expected = linear_match(address, vendor_ips)
        got = {v: matching_prefixes(index, v, address) for v in vendor_ips}
        assert got == expected
        nested += any(len(p) > 1 for p in expected.values())
    assert nested > 50  # the sample really exercises overlapping prefixes
