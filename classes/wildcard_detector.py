import asyncio
import sys
import uuid
from collections import Counter, defaultdict

import aiodns

from classes.dns_constants import NO_DATA, NXDOMAIN, is_dns_error_present

# Number of random labels probed per zone. More than one guards against a single
# lucky collision with a real host; all must resolve before a zone is called
# wildcarded.
PROBE_COUNT = 2
# Rounds of probes lost to errors before a zone is left unmarked for the run.
PROBE_FAILURE_LIMIT = 3


class WildcardDetector:
    """
    Detects wildcard DNS records so catch-all resolutions can be told apart from
    real hosts.

    A zone serving `*.example.com` resolves every name under it, so an enumerated
    list produces thousands of "resolved" domains that do not exist as hosts. Left
    unflagged, those bury the findings that matter.

    Detection probes random labels that are almost certainly not real. If they all
    resolve, the zone answers for anything and the addresses they return are the
    wildcard address set. Results are cached per zone, so a scan costs one probe
    per zone rather than one per domain.
    """

    def __init__(self, aiodns_resolver, env_manager, probe_count=PROBE_COUNT):
        self.aiodns_resolver = aiodns_resolver
        self.env_manager = env_manager
        self._probe_count = probe_count
        self._cache = {}
        self._failures = Counter()
        # One lock per zone: a slow zone must not hold up the others.
        self._locks = defaultdict(asyncio.Lock)

    @staticmethod
    def parent_zone(domain):
        """
        The zone a wildcard would live in for this domain — the name with its
        leftmost label removed.

        `foo.example.com` -> `example.com`, catching `*.example.com`.
        `a.b.example.com` -> `b.example.com`, catching `*.b.example.com`.

        Returns None for a name with no subdomain (`example.com`), which cannot be
        covered by a wildcard in its own zone.
        """
        labels = domain.strip().rstrip(".").split(".")
        if len(labels) <= 2:
            return None
        return ".".join(labels[1:])

    async def wildcard_ips(self, domain):
        """The wildcard address set covering this domain; empty if none."""
        zone = self.parent_zone(domain)
        if zone is None:
            return frozenset()

        async with self._locks[zone]:
            if zone in self._cache:
                return self._cache[zone]
            addresses = await self._probe_zone(zone)
            if addresses is None:  # unknown: probe again for the next name
                self._failures[zone] += 1
                if self._failures[zone] < PROBE_FAILURE_LIMIT:
                    return frozenset()
                message = (
                    f"Wildcard status of {zone} is unknown: its probes keep failing"
                )
                self.env_manager.log_error(message)
                print(message, file=sys.stderr)  # the log is quiet by default
                addresses = frozenset()
            self._cache[zone] = addresses
            return addresses

    async def _probe_zone(self, zone):
        """The zone's wildcard addresses, empty if none, None if errors hid it."""
        addresses = set()
        for _ in range(self._probe_count):
            probe = f"{uuid.uuid4().hex}.{zone}"
            resolved = set()
            unknown = False
            for record_type in ("A", "AAAA"):
                try:
                    answers = await self._query(probe, record_type)
                except aiodns.error.DNSError as e:
                    self.env_manager.log_info(
                        f"Wildcard probe {record_type} {probe}: {e}"
                    )
                    # The name does not exist in either family: no wildcard.
                    if is_dns_error_present(e, [NXDOMAIN]) and not resolved:
                        return frozenset()
                    unknown = unknown or not is_dns_error_present(e, [NO_DATA])
                    continue
                resolved.update(answer.host for answer in answers)

            if not resolved:
                return None if unknown else frozenset()
            addresses.update(resolved)

        self.env_manager.log_info(
            f"Wildcard DNS detected for zone {zone} -> {sorted(addresses)}"
        )
        return frozenset(addresses)

    async def _query(self, name, record_type):
        """One lookup, retried while the error says nothing about the name."""
        for attempt in range(self.env_manager.retries + 1):
            try:
                return await self.aiodns_resolver.query(name, record_type)
            except aiodns.error.DNSError as e:
                final = is_dns_error_present(e, [NXDOMAIN, NO_DATA])
                if final or attempt == self.env_manager.retries:
                    raise

    async def classify(self, domain, resolved_ips):
        """
        Report the two things DNS can actually establish about a resolution.

        Returns one of:

        `None`
            The zone does not answer for random names. The resolution stands on
            its own and nothing is claimed about it.

        `"WILDCARD"`
            Every address matches ones the probe observed. This resolution is a
            catch-all answer — the strongest statement available.

        `"WILDCARD_ZONE"`
            The zone answers for anything, but these addresses were not among
            those observed. Two causes are indistinguishable here: a catch-all
            served from a pool larger than the probe sampled, or a genuine host.
            Either way the resolution is not evidence the name exists, because
            everything in this zone resolves.

        Separating the two matters because the earlier single verdict conflated
        them. Testing addresses against a sampled set silently misses catch-alls
        behind large rotating fleets, and reporting only that test made a miss
        look like a clean result. The zone-level fact is always reliable; the
        address-level one is precise but incomplete. Both are reported so the
        consumer can weigh them rather than inherit a false binary.
        """
        wildcard = await self.wildcard_ips(domain)
        if not wildcard:
            return None
        if resolved_ips and set(resolved_ips).issubset(wildcard):
            return "WILDCARD"
        return "WILDCARD_ZONE"
