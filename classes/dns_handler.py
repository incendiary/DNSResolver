import asyncio

import aiodns
import dns.exception
import dns.resolver

from classes.dns_constants import (
    NO_DATA,
    NXDOMAIN,
    SERVFAIL,
    is_dns_error_present,
)
from classes.records import Unresolved
from classes.takeover_detector import TakeoverDetector
from classes.wildcard_detector import WildcardDetector


class DNSHandler:
    def __init__(self, env_manager):
        self.env_manager = env_manager
        nameservers = [
            nameserver.strip()
            for nameserver in (self.env_manager.nameservers or [])
            if nameserver.strip()
        ]
        resolver_options = {}
        if self.env_manager.timeout is not None:
            resolver_options["timeout"] = self.env_manager.timeout
        if nameservers:
            resolver_options["nameservers"] = nameservers

        self.aiodns_resolver = aiodns.DNSResolver(**resolver_options)
        self.dnspython_resolver = dns.resolver.Resolver()
        if self.env_manager.timeout is not None:
            self.dnspython_resolver.timeout = self.env_manager.timeout
        if nameservers:
            self.dnspython_resolver.nameservers = nameservers
        if self.env_manager.timeout is not None:
            # `lifetime` covers the whole query: leave each server its turn.
            servers = nameservers or self.dnspython_resolver.nameservers
            self.dnspython_resolver.lifetime = self.env_manager.timeout * len(servers)

        self.takeover_detector = TakeoverDetector(self.aiodns_resolver, env_manager)
        self.wildcard_detector = WildcardDetector(self.aiodns_resolver, env_manager)
        # (domain, family) -> answer, kept for the attempts that follow.
        self._answers = {}

    async def log_and_write_dns_error(self, domain, error, additional_message=""):
        record = Unresolved(domain, str(error), additional_message)
        self.env_manager.log_error(record.pipe())
        self.env_manager.records.append(record)
        await self.env_manager.write_to_file(
            self.env_manager.output_files["standard"]["unresolved"],
            record.pipe(),
        )

    async def handle_domain_resolution_errors(
        self, domain_context, current_domain, error, final_retry
    ):
        self.env_manager.log_info(
            f"Handling DNS error for {current_domain}: {error} | final_retry={final_retry}"
        )

        fallback_ips = await self._resolve_with_dnspython(current_domain)
        # Whatever the error, and even if the fallback answered: a takeover
        # candidate can sit behind any of them.
        is_candidate = await self.takeover_detector.handle_takeover_checks(
            domain_context, current_domain
        )
        if fallback_ips:
            self.env_manager.log_info(
                "Domain %s resolved successfully with dnspython_resolver to %s.",
                current_domain,
                fallback_ips,
            )
            return True, fallback_ips

        # A candidate ends the retries only if the name itself answered. After a
        # timeout or SERVFAIL its addresses are still unknown: try them again.
        if is_candidate and (
            final_retry or is_dns_error_present(error, [NO_DATA, NXDOMAIN])
        ):
            return True, []

        if final_retry:
            if is_dns_error_present(error, [SERVFAIL]):
                await self.log_and_write_dns_error(
                    current_domain, error, "Could not contact DNS servers"
                )
            else:
                await self.log_and_write_dns_error(current_domain, error)
            self.env_manager.log_error(
                f"DNS resolution error for {current_domain}: {error} | final_retry={final_retry}"
            )

        return False, []

    async def _resolve_with_dnspython(self, current_domain):
        """Resolve both address families without blocking the asyncio event loop."""
        loop = asyncio.get_running_loop()
        results = await asyncio.gather(
            loop.run_in_executor(
                None, self.dnspython_resolver.resolve, current_domain, "A"
            ),
            loop.run_in_executor(
                None, self.dnspython_resolver.resolve, current_domain, "AAAA"
            ),
            return_exceptions=True,
        )

        expected_errors = (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        )
        final_ips = []
        for result in results:
            if isinstance(result, BaseException):
                if not isinstance(result, expected_errors):
                    raise result
                self.env_manager.log_info(
                    "DNS error with dnspython_resolver for %s: %s",
                    current_domain,
                    result,
                )
                continue
            final_ips.extend(str(answer) for answer in result)

        return final_ips

    async def resolve_domain_async(self, domain_context, final_retry=True):
        current_domain = domain_context.get_domain()
        self.env_manager.log_info(f"Resolving {current_domain}")

        # Query A and AAAA concurrently. A host with only AAAA records is still
        # resolvable, so treating an A-record failure as "unresolved" would be
        # wrong for IPv6-only hosts.
        a_result, aaaa_result = await asyncio.gather(
            self.aiodns_resolver.query(current_domain, "A"),
            self.aiodns_resolver.query(current_domain, "AAAA"),
            return_exceptions=True,
        )

        # Anything that is not a DNSError is a genuine fault (not a DNS answer
        # about the domain) — propagate it as the un-gathered code used to.
        for result in (a_result, aaaa_result):
            if isinstance(result, BaseException) and not isinstance(
                result, aiodns.error.DNSError
            ):
                raise result

        both_failed = all(
            isinstance(result, BaseException) for result in (a_result, aaaa_result)
        )

        # A lookup that failed now but answered on an earlier attempt uses that
        # answer. NO_DATA and NXDOMAIN are answers themselves, so they stand.
        results = []
        for family, result in (("A", a_result), ("AAAA", aaaa_result)):
            if not isinstance(result, BaseException):
                self._answers[current_domain, family] = result
            elif not is_dns_error_present(result, [NO_DATA, NXDOMAIN]):
                result = self._answers.get((current_domain, family), result)
            results.append(result)
        a_result, aaaa_result = results

        a_error = a_result if isinstance(a_result, BaseException) else None
        aaaa_error = aaaa_result if isinstance(aaaa_result, BaseException) else None

        # Only when BOTH record types fail is the domain unresolved. The A error
        # is passed on so the existing NXDOMAIN/SERVFAIL handling is unchanged.
        if a_error is not None and aaaa_error is not None:
            self.env_manager.log_info(
                f"DNS error for {current_domain}: A={a_error} | AAAA={aaaa_error}"
            )
            # NO_DATA answers for its own family only: report the other's failure.
            error = aaaa_error if is_dns_error_present(a_error, [NO_DATA]) else a_error
            return await self.handle_domain_resolution_errors(
                domain_context, current_domain, error, final_retry=final_retry
            )

        # One family answering does not make the other's failure an answer: retry,
        # and if it still fails keep what was found and say it is partial.
        failed = [
            (family, error)
            for family, error in (("A", a_error), ("AAAA", aaaa_error))
            if error is not None
            and not is_dns_error_present(error, [NO_DATA, NXDOMAIN])
        ]
        if failed and not final_retry:
            return False, []

        final_ips = []
        for result in (a_result, aaaa_result):
            if not isinstance(result, BaseException):
                final_ips.extend(answer.host for answer in result)

        # Only a kept answer is left, so the fallback has not been asked yet.
        if failed and both_failed:
            fallback_ips = await self._resolve_with_dnspython(current_domain)
            final_ips.extend(ip for ip in fallback_ips if ip not in final_ips)

        for family, error in failed:
            if not any((":" in ip) == (family == "AAAA") for ip in final_ips):
                await self.log_and_write_dns_error(
                    current_domain, error, f"Partial result: the {family} lookup failed"
                )

        # IPv4 first, then IPv6 — stable ordering for the pipe-delimited output.
        final_ips.sort(key=lambda ip: ":" in ip)

        self.env_manager.log_info(
            f"Successfully resolved {current_domain} to {final_ips}"
        )
        await self.takeover_detector.handle_takeover_checks(
            domain_context, current_domain
        )
        return True, final_ips
