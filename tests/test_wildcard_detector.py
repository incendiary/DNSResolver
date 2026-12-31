"""
Tests for WildcardDetector.

A zone serving `*.example.com` answers for every name under it, so an enumerated
list yields thousands of "resolved" domains that are not real hosts. These tests
pin down when that is detected, when it is not, and that detection costs one
probe per zone rather than one per domain.

All DNS is mocked — no test performs a real query.
"""

from unittest.mock import AsyncMock, MagicMock

import aiodns
import pytest

from classes.dns_constants import NO_DATA, NXDOMAIN, TIMEOUT
from classes.wildcard_detector import WildcardDetector


def dns_answer(ip):
    answer = MagicMock()
    answer.host = ip
    return answer


def make_nxdomain():
    return aiodns.error.DNSError(NXDOMAIN, "Domain not found")


@pytest.fixture
def env_manager():
    env = MagicMock()
    env.log_info = MagicMock()
    env.retries = 2
    return env


# ---------------------------------------------------------------------------
# parent_zone
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        pytest.param("foo.example.com", "example.com", id="strips_leftmost_label"),
        # `a.b.example.com` is covered by `*.b.example.com`, not `*.example.com`.
        pytest.param("a.b.example.com", "b.example.com", id="deep_name_nearest_zone"),
        pytest.param("foo.example.com.", "example.com", id="tolerates_trailing_dot"),
    ],
)
def test_parent_zone(name, expected):
    assert WildcardDetector.parent_zone(name) == expected


def test_parent_zone_none_for_apex():
    """A name with no subdomain cannot be covered by a wildcard in its own zone."""
    assert WildcardDetector.parent_zone("example.com") is None


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------


async def test_wildcard_detected_when_random_labels_resolve(env_manager):
    """Every random probe resolving means the zone answers for anything."""
    resolver = MagicMock()
    resolver.query = AsyncMock(return_value=[dns_answer("192.0.2.1")])
    detector = WildcardDetector(resolver, env_manager)

    ips = await detector.wildcard_ips("anything.example.com")

    assert ips == frozenset({"192.0.2.1"})


async def test_no_wildcard_when_random_label_does_not_resolve(env_manager):
    """The normal case: a random name is absent, so there is no wildcard."""
    resolver = MagicMock()
    resolver.query = AsyncMock(side_effect=make_nxdomain())
    detector = WildcardDetector(resolver, env_manager)

    ips = await detector.wildcard_ips("real.example.com")

    assert ips == frozenset()


async def test_apex_domain_is_never_probed(env_manager):
    """A name with no subdomain needs no probe at all."""
    resolver = MagicMock()
    resolver.query = AsyncMock(return_value=[dns_answer("192.0.2.1")])
    detector = WildcardDetector(resolver, env_manager)

    ips = await detector.wildcard_ips("example.com")

    assert ips == frozenset()
    resolver.query.assert_not_called()


async def test_zone_probed_once_and_cached_across_domains(env_manager):
    """
    The cost guarantee: many domains in one zone trigger a single probe round,
    not one per domain.
    """
    resolver = MagicMock()
    resolver.query = AsyncMock(return_value=[dns_answer("192.0.2.1")])
    detector = WildcardDetector(resolver, env_manager, probe_count=2)

    for name in ("a.example.com", "b.example.com", "c.example.com"):
        await detector.wildcard_ips(name)

    # One probe round (A + AAAA per label) despite three domains in the zone.
    assert resolver.query.call_count == 4


async def test_probes_use_random_labels(env_manager):
    """Probe names must be unlikely to exist, or detection is meaningless."""
    resolver = MagicMock()
    resolver.query = AsyncMock(return_value=[dns_answer("192.0.2.1")])
    detector = WildcardDetector(resolver, env_manager, probe_count=2)

    await detector.wildcard_ips("host.example.com")

    probed = [call.args[0] for call in resolver.query.call_args_list]
    assert len(set(probed)) == 2, "each probe should use a distinct random label"
    for name in probed:
        assert name.endswith(".example.com")
        label = name.split(".")[0]
        assert len(label) >= 16, "label should be long enough not to collide"


# ---------------------------------------------------------------------------
# Regression guards for the dual-stack and no-AAAA wildcard cases, asserted
# through classify (the only verdict path left).
# ---------------------------------------------------------------------------


async def test_wildcard_set_includes_both_address_families(env_manager):
    """
    Resolution records A and AAAA, so the wildcard set must as well. A dual-stack
    catch-all whose IPv6 addresses were missing from the set would never match,
    and the wildcard would go undetected.
    """

    async def query_side_effect(domain, record_type):
        if record_type == "A":
            return [dns_answer("185.199.108.153")]
        return [dns_answer("2606:50c0:8000::153")]

    resolver = MagicMock()
    resolver.query = AsyncMock(side_effect=query_side_effect)
    detector = WildcardDetector(resolver, env_manager, probe_count=1)

    verdict = await detector.classify(
        "ghost.example.com", ["185.199.108.153", "2606:50c0:8000::153"]
    )

    assert verdict == "WILDCARD"


async def test_zone_without_aaaa_still_detected(env_manager):
    """A wildcard zone serving only IPv4 is normal and must still be detected."""

    async def query_side_effect(domain, record_type):
        if record_type == "A":
            return [dns_answer("192.0.2.1")]
        raise make_nxdomain()

    resolver = MagicMock()
    resolver.query = AsyncMock(side_effect=query_side_effect)
    detector = WildcardDetector(resolver, env_manager, probe_count=1)

    assert await detector.classify("ghost.example.com", ["192.0.2.1"]) == "WILDCARD"


# ---------------------------------------------------------------------------
# classify — the two-tier verdict
#
# Testing addresses against a sampled set silently misses catch-alls behind
# large rotating fleets. The zone-level fact is always reliable; the
# address-level one is precise but incomplete. Both are reported.
# ---------------------------------------------------------------------------


async def test_classify_returns_none_outside_a_wildcard_zone(env_manager):
    """An ordinary zone must be left entirely alone."""
    resolver = MagicMock()
    resolver.query = AsyncMock(side_effect=make_nxdomain())
    detector = WildcardDetector(resolver, env_manager)

    assert await detector.classify("real.example.com", ["192.0.2.1"]) is None


# A zone that answers for anything, classified against what the probe sampled.
# "unsampled" is the rotating-pool case: the name landed on addresses the probe
# never saw. Previously that returned a flat False and the catch-all was
# reported as a real target.
@pytest.mark.parametrize(
    ("name", "addresses", "expected"),
    [
        pytest.param("ghost.example.com", ["192.0.2.1"], "WILDCARD", id="exact_match"),
        pytest.param(
            "elsewhere.example.com", ["203.0.113.9"], "WILDCARD_ZONE", id="unsampled"
        ),
        pytest.param("ghost.example.com", [], "WILDCARD_ZONE", id="empty_resolution"),
    ],
)
async def test_classify_in_wildcard_zone(env_manager, name, addresses, expected):
    resolver = MagicMock()
    resolver.query = AsyncMock(return_value=[dns_answer("192.0.2.1")])
    detector = WildcardDetector(resolver, env_manager)

    assert await detector.classify(name, addresses) == expected


# ---------------------------------------------------------------------------
# Probe errors are not answers
# ---------------------------------------------------------------------------


def make_error(code):
    return aiodns.error.DNSError(code, "test error")


async def test_one_probe_timeout_does_not_hide_a_wildcard(env_manager):
    errors = [make_error(TIMEOUT)]

    async def query(domain, record_type):
        if errors:
            raise errors.pop()
        return [dns_answer("192.0.2.1")]

    resolver = MagicMock()
    resolver.query = query
    detector = WildcardDetector(resolver, env_manager)

    for name in ("a.example.com", "b.example.com"):
        assert await detector.classify(name, ["192.0.2.1"]) == "WILDCARD"


async def test_an_ipv6_only_wildcard_is_detected(env_manager):
    async def query(domain, record_type):
        if record_type == "A":
            raise make_error(NO_DATA)
        return [dns_answer("2001:db8::1")]

    resolver = MagicMock()
    resolver.query = query
    detector = WildcardDetector(resolver, env_manager)

    assert await detector.classify("a.example.com", ["2001:db8::1"]) == "WILDCARD"


async def test_a_probe_that_only_errors_is_not_cached(env_manager):
    resolver = MagicMock()
    resolver.query = AsyncMock(side_effect=make_error(TIMEOUT))
    detector = WildcardDetector(resolver, env_manager)
    assert await detector.classify("a.example.com", ["192.0.2.1"]) is None

    resolver.query = AsyncMock(return_value=[dns_answer("192.0.2.1")])
    assert await detector.classify("b.example.com", ["192.0.2.1"]) == "WILDCARD"
