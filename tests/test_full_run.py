"""
Full runs of resolver.run() over scripted DNS answers, for behaviour that only
shows across names and retry attempts. No network.
"""

import io
import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import aiodns
import dns.exception
import pytest

import resolver
from classes.dns_constants import NO_DATA, NXDOMAIN, TIMEOUT
from classes.environment_manager import EnvironmentManager
from tests.test_golden_run import CATALOGUES


class _SilentFallback:
    """The dnspython second opinion: never rescues a lookup."""

    nameservers = ["192.0.2.53"]

    def resolve(self, name, rtype):
        raise dns.exception.Timeout()


@pytest.fixture
def run_dns(tmp_path):
    """
    run_dns(hosts, answer) -> (env_manager, queries).

    `answer(name, rtype, nth)` returns a list of addresses (or nameservers), a
    CNAME target, or a DNS error code; `nth` counts that exact query.
    """

    async def run(hosts, answer, *options):
        queries = Counter()

        class Scripted:
            async def query(self, name, rtype):
                name = name.rstrip(".")
                queries[name, rtype] += 1
                value = answer(name, rtype, queries[name, rtype])
                if isinstance(value, int):
                    raise aiodns.error.DNSError(value, "scripted")
                if rtype == "CNAME":
                    return SimpleNamespace(cname=value)
                return [SimpleNamespace(host=item) for item in value]

        domains = tmp_path / "domains.txt"
        domains.write_text("".join(f"{host}\n" for host in hosts), encoding="utf-8")
        with (
            patch("classes.dns_handler.aiodns.DNSResolver", return_value=Scripted()),
            patch(
                "classes.dns_handler.dns.resolver.Resolver",
                return_value=_SilentFallback(),
            ),
            patch("resolver.fetch_aws_ip_ranges", return_value=CATALOGUES["aws"]),
            patch(
                "resolver.fetch_google_cloud_ip_ranges",
                return_value=CATALOGUES["gcp"],
            ),
            patch("resolver.fetch_azure_ip_ranges", return_value=CATALOGUES["azure"]),
        ):
            env_manager = EnvironmentManager(
                argv=[
                    str(domains),
                    "-o",
                    str(tmp_path / "out"),
                    "--retries",
                    "2",
                    *options,
                ],
                log_file=None,
            )
            await resolver.run(env_manager)
        return env_manager, queries

    return run


def lines(env_manager, prefix=""):
    return [
        record.pipe()
        for record in env_manager.records
        if record.pipe().startswith(prefix)
    ]


async def test_cname_chain_ending_in_a_name_without_addresses_is_not_dangling(run_dns):
    chain = {
        "s1._domainkey.example.com": "b.example.net",
        "b.example.net": "c.example.org",  # exists, publishes TXT only
    }

    def answer(name, rtype, _nth):
        return chain.get(name, NO_DATA) if rtype == "CNAME" else NO_DATA

    env_manager, _ = await run_dns(["s1._domainkey.example.com"], answer)

    assert lines(env_manager, "DANGLING") == []


async def test_cname_to_a_live_apex_without_addresses_is_not_a_takeover(run_dns):
    def answer(name, rtype, _nth):
        if rtype == "CNAME":
            return "apex.example.org" if name == "w.example.com" else NO_DATA
        if rtype == "NS":
            return ["ns.example.net"]  # follows the CNAME to the apex
        if name == "ns.example.net" and rtype == "A":
            return ["192.0.2.53"]
        return NO_DATA

    env_manager, _ = await run_dns(["w.example.com"], answer)

    assert lines(env_manager, "NS_TAKEOVER") == []


async def test_a_dead_nameserver_does_not_end_retries_after_a_timeout(run_dns):
    def answer(name, rtype, nth):
        if name == "dead.example.net":
            return NXDOMAIN
        if name == "ns.example.net":
            return ["192.0.2.53"]
        if rtype == "NS":
            return ["ns.example.net", "dead.example.net"]
        if rtype == "A":
            return TIMEOUT if nth == 1 else ["192.0.2.10"]
        if rtype == "AAAA" and nth == 1:
            return TIMEOUT
        return NO_DATA

    env_manager, _ = await run_dns(["example.com"], answer)

    assert lines(env_manager, "example.com|") == ["example.com|192.0.2.10"]
    assert len(lines(env_manager, "NS_TAKEOVER")) == 1


@pytest.mark.parametrize("a_error", [TIMEOUT, NO_DATA])
async def test_a_candidate_is_retried_until_the_last_attempt(run_dns, a_error):
    def answer(name, rtype, _nth):
        if name == "dead.example.net":
            return NXDOMAIN
        if rtype == "NS":
            return ["dead.example.net"]
        if rtype == "A":
            return a_error
        return TIMEOUT if rtype == "AAAA" else NO_DATA

    env_manager, queries = await run_dns(["example.com"], answer)

    assert queries["example.com", "AAAA"] == 3
    assert len(lines(env_manager, "NS_TAKEOVER")) == 1


async def test_an_address_from_an_early_attempt_is_kept(run_dns):
    def answer(name, rtype, nth):
        if name != "h.example.com":
            return NXDOMAIN  # the wildcard probes
        if rtype == "A":
            return ["192.0.2.10"] if nth == 1 else TIMEOUT
        if rtype == "AAAA":
            return TIMEOUT
        return NO_DATA

    env_manager, queries = await run_dns(["h.example.com"], answer)

    assert queries["h.example.com", "AAAA"] == 3
    assert lines(env_manager, "h.example.com|") == ["h.example.com|192.0.2.10"]
    assert "AAAA lookup failed" in lines(env_manager, "DNS resolution error")[0]


async def test_failing_wildcard_probes_are_given_up_for_the_zone(run_dns):
    hosts = [f"host{number}.example.com" for number in range(40)]

    def answer(name, rtype, _nth):
        if name.startswith("host"):
            return ["192.0.2.10"] if rtype == "A" else NO_DATA
        return TIMEOUT  # every probe

    env_manager, queries = await run_dns(hosts, answer)

    probes = sum(count for (name, _), count in queries.items() if name not in hosts)
    # Three rounds of A and AAAA, each tried once and retried twice.
    assert probes == 18
    assert len(lines(env_manager, "host")) == 40


@pytest.mark.parametrize("encoding", ["latin-1", "cp932"])
async def test_the_summary_prints_on_a_legacy_console(run_dns, monkeypatch, encoding):
    console = io.TextIOWrapper(io.BytesIO(), encoding=encoding)
    monkeypatch.setattr(sys, "stdout", console)

    env_manager, _ = await run_dns(["aws.example.com"], _one_address)

    assert (Path(env_manager.output_dir) / "allocator-targets-v1.json").exists()
    assert b"Run Summary" in console.buffer.getvalue()


async def test_a_summary_that_cannot_print_does_not_fail_the_run(run_dns):
    with patch("resolver.RunSummary.display", side_effect=ValueError("no console")):
        env_manager, _ = await run_dns(["aws.example.com"], _one_address)

    assert (Path(env_manager.output_dir) / "allocator-targets-v1.json").exists()


def _one_address(name, rtype, _nth):
    if name == "aws.example.com" and rtype == "A":
        return ["198.18.0.10"]
    return NXDOMAIN if name != "aws.example.com" else NO_DATA


@pytest.mark.parametrize("encoding", ["latin-1", "cp932"])
async def test_a_legacy_console_prints_the_whole_summary_with_findings(
    run_dns, monkeypatch, encoding
):
    console = io.TextIOWrapper(io.BytesIO(), encoding=encoding)
    monkeypatch.setattr(sys, "stdout", console)

    def answer(name, rtype, _nth):
        if name == "d.example.com":
            return "gone.s3.amazonaws.com" if rtype == "CNAME" else NO_DATA
        return NXDOMAIN

    await run_dns(["d.example.com"], answer)

    # The recommendation comes from config.json, which is not plain ASCII.
    assert b"Output :" in console.buffer.getvalue()


async def test_giving_up_on_a_wildcard_zone_is_shown(run_dns, capsys):
    hosts = [f"host{number}.example.com" for number in range(3)]  # a round each

    def answer(name, rtype, _nth):
        if name in hosts:
            return ["192.0.2.10"] if rtype == "A" else NO_DATA
        return TIMEOUT

    await run_dns(hosts, answer)

    assert "example.com is unknown" in capsys.readouterr().err


async def test_the_fallback_still_supplies_the_family_a_kept_answer_lacks(run_dns):
    def answer(name, rtype, nth):
        if name != "h.example.com":
            return NXDOMAIN
        if rtype == "A":
            return ["192.0.2.10"] if nth == 1 else TIMEOUT
        return TIMEOUT if rtype == "AAAA" else NO_DATA

    def fallback(_self, _name, rtype):
        if rtype == "AAAA":
            return ["2001:db8::10"]
        raise dns.exception.Timeout()

    with patch.object(_SilentFallback, "resolve", fallback):
        env_manager, _ = await run_dns(["h.example.com"], answer)

    assert lines(env_manager, "h.example.com|") == [
        "h.example.com|192.0.2.10|2001:db8::10"
    ]
    assert lines(env_manager, "DNS resolution error") == []


async def test_evidence_is_collected_once_across_attempts(run_dns):
    def answer(name, rtype, _nth):
        if name == "dead.example.net":
            return NXDOMAIN
        if rtype == "NS":
            return ["dead.example.net"]
        return TIMEOUT if rtype in ("A", "AAAA") else NO_DATA

    with patch(
        "classes.takeover_detector.EvidenceCollector.perform_dns_evidence"
    ) as collect:
        env_manager, _ = await run_dns(["example.com"], answer, "--evidence")

    assert collect.await_count == len(env_manager.nameservers or [None])


async def test_the_fallback_is_asked_when_one_family_never_answers(run_dns):
    def answer(name, rtype, _nth):
        if name != "h.example.com":
            return NXDOMAIN
        if rtype == "A":
            return ["192.0.2.10"]
        return TIMEOUT if rtype == "AAAA" else NO_DATA

    def fallback(_self, _name, rtype):
        if rtype == "AAAA":
            return ["2001:db8::10"]
        return ["192.0.2.10"]

    with patch.object(_SilentFallback, "resolve", fallback):
        env_manager, _ = await run_dns(["h.example.com"], answer)

    assert lines(env_manager, "h.example.com|") == [
        "h.example.com|192.0.2.10|2001:db8::10"
    ]
