import asyncio

import aiodns

from classes.dns_constants import NO_DATA, NXDOMAIN, SERVFAIL, is_dns_error_present
from classes.domain_categoriser import DomainCategoriser
from classes.evidence_collector import EvidenceCollector
from classes.records import Dangling, NsTakeover

MAX_CNAME_DEPTH = 20


class TakeoverDetector:
    def __init__(self, aiodns_resolver, env_manager):
        self.aiodns_resolver = aiodns_resolver
        self.env_manager = env_manager
        self.evidence_collector = EvidenceCollector(env_manager)
        self._collected = set()  # (domain, reason): a retry does not repeat it

    async def collect_evidence(self, domain, reason, output_files):
        if not self.env_manager.evidence or (domain, reason) in self._collected:
            return
        self._collected.add((domain, reason))
        tasks = [
            self.evidence_collector.perform_dns_evidence(
                domain,
                nameserver,
                reason,
                output_files["evidence"]["dns"],
            )
            # None: ask the system resolver.
            for nameserver in self.env_manager.nameservers or [None]
        ]
        # Evidence is supporting material: a failure must not lose the run.
        for result in await asyncio.gather(*tasks, return_exceptions=True):
            if isinstance(result, Exception):
                self.env_manager.log_error(
                    f"Evidence collection failed for {domain}: {result}"
                )

    async def check_ns_takeover(self, domain_context, domain):
        original_domain = domain_context.get_domain()
        output_files = self.env_manager.output_files
        self.env_manager.log_info(f"Checking NS takeover for domain: {domain}")
        try:
            ns_records = await self.aiodns_resolver.query(domain, "NS")
        except aiodns.error.DNSError as e:
            self.env_manager.log_info(f"Error querying NS records for {domain}: {e}")
            return False

        found = False
        for ns in ns_records:
            ns_domain = str(ns.host).strip(".")
            self.env_manager.log_info(f"NS record found: {ns_domain}")
            if not await self._nameserver_is_dead(ns_domain):
                continue
            found = True
            record = NsTakeover(original_domain, domain, ns_domain)
            self.env_manager.records.append(record)
            await self.env_manager.write_to_file(
                output_files["standard"]["takeover"], record.pipe()
            )
            self.env_manager.log_info(f"NS takeover possible for domain {domain}")
        if found:
            await self.collect_evidence(domain, "ns_takeover", output_files)
        return found

    async def _nameserver_is_dead(self, ns_domain):
        """NXDOMAIN, or SERVFAIL on the first try and on every retry."""
        for _ in range(self.env_manager.retries + 1):
            try:
                await self.aiodns_resolver.query(ns_domain, "A")
                return False
            except aiodns.error.DNSError as e:
                if is_dns_error_present(e, [NXDOMAIN]):
                    return True
                if not is_dns_error_present(e, [SERVFAIL]):
                    return False
        return True

    async def handle_takeover_checks(self, domain_context, current_domain):
        self.env_manager.log_info(
            f"Running takeover checks for domain: {current_domain}"
        )
        is_dangling = await self.check_dangling_cname_async(
            domain_context, current_domain
        )
        self.env_manager.log_info(
            f"Dangling CNAME check for {current_domain}: {is_dangling}"
        )
        is_nstakeover = await self.check_ns_takeover(domain_context, current_domain)
        self.env_manager.log_info(
            f"NS takeover check for {current_domain}: {is_nstakeover}"
        )
        return bool(is_dangling or is_nstakeover)

    async def check_dangling_cname_async(
        self, domain_context, current_domain, depth=0, chain=None
    ):
        """True: dangling. False: not dangling. None: a DNS error left it unknown."""
        if chain is None:
            chain = [current_domain]

        if depth >= MAX_CNAME_DEPTH:
            self.env_manager.log_info(
                f"CNAME chain depth limit ({MAX_CNAME_DEPTH}) reached for "
                f"{current_domain} — treating as non-dangling"
            )
            return False

        original_domain = domain_context.get_domain()
        output_files = self.env_manager.output_files
        self.env_manager.log_info(
            f"Checking for dangling CNAME for domain: {current_domain}"
        )
        try:
            cname_answer = await self.aiodns_resolver.query(current_domain, "CNAME")
            self.env_manager.log_info(
                f"CNAME query response for {current_domain}: {cname_answer}"
            )
            if cname_answer:
                self.env_manager.log_info(f"Domain {current_domain} is a CNAME record.")
                target = cname_answer.cname
                if not target.endswith("."):
                    target += "."
                self.env_manager.log_info(f"CNAME target: {target}")
                dangling = await self.check_dangling_cname_async(
                    domain_context, target, depth + 1, chain + [target]
                )
                # A target that is not dangling settles this name too: its own
                # address, MX and NS lookups only follow the CNAME. A loop never
                # reaches a target to settle it, so it is still judged here.
                looped = target.rstrip(".").lower() in [
                    name.rstrip(".").lower() for name in chain
                ]
                if dangling is not False or not looped:
                    return dangling
        except aiodns.error.DNSError as e:
            self.env_manager.log_info(f"Error querying CNAME for {current_domain}: {e}")
            if not is_dns_error_present(e, [NXDOMAIN]):
                return False if is_dns_error_present(e, [NO_DATA]) else None

        for record_type in ["A", "AAAA", "MX"]:
            try:
                await self.aiodns_resolver.query(current_domain, record_type)
                self.env_manager.log_info(
                    f"Domain {current_domain} has a valid {record_type} record."
                )
                return False
            except aiodns.error.DNSError as e:
                self.env_manager.log_info(
                    f"Error querying {record_type} for {current_domain}: {e}"
                )
                if is_dns_error_present(e, [NO_DATA]):
                    continue
                if is_dns_error_present(e, [NXDOMAIN]):
                    break
                return None

        try:
            await self.aiodns_resolver.query(current_domain, "NS")
            record = NsTakeover(original_domain, current_domain, "-")
            self.env_manager.records.append(record)
            await self.env_manager.write_to_file(
                output_files["standard"]["takeover"], record.pipe()
            )
            self.env_manager.log_info(
                f"NS takeover possible for domain {current_domain}"
            )
            return False
        except aiodns.error.DNSError as e:
            self.env_manager.log_info(f"Error querying NS for {current_domain}: {e}")

        # A takeover candidate requires a CNAME that points somewhere unclaimable,
        # so the dangling name is always a target, never the host itself. A host
        # with no CNAME simply does not exist, and one whose target is alive is
        # not dangling. The caller still reports it as unresolved.
        if depth == 0:
            self.env_manager.log_info(
                f"Domain {current_domain} is not a takeover candidate"
            )
            return False

        if depth > 0 and current_domain.rstrip(".") == original_domain.rstrip("."):
            category = "self_referential"
            recommendation = (
                "Remove or correct the CNAME — the domain points to itself "
                "and will never resolve"
            )
            evidence_link = "N/A"
        else:
            patterns = self.env_manager.patterns
            category, recommendation, evidence_link = (
                DomainCategoriser.categorise_domain(current_domain, patterns)
            )
        chain_str = " -> ".join(h.rstrip(".") for h in chain)
        record = Dangling(
            original_domain,
            current_domain,
            category,
            recommendation,
            evidence_link,
            depth,
            chain_str,
        )
        self.env_manager.records.append(record)
        await self.env_manager.write_to_file(
            output_files["standard"]["takeover"], record.pipe()
        )
        self.env_manager.log_info(
            f"Domain {current_domain} is a dangling CNAME with category: {category}"
        )
        await self.collect_evidence(current_domain, "dangling", output_files)
        return True
