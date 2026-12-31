"""
Match resolved addresses against the provider ranges and write one handoff
record per published attribution, for downstream tooling:

    domain|ip|provider|region|service|prefix|border_group

The file is consumed by another tool rather than read as prose. One address can
produce several lines when it matches overlapping prefixes or a prefix has
several published attributions. Region, service and border group come from the
provider's own published ranges; unpublished fields read 'unknown' rather than
being inferred.

Records from a zone that answers for anything are prefixed with the verdict:
`WILDCARD|` for a confirmed catch-all, `WILDCARD_ZONE|` where the zone is
wildcarded but these addresses were not among those sampled. Neither address can
be attributed to the domain rather than to the platform.
"""

import ipaddress

from classes.custom_exceptions import OutputWriteError
from classes.records import CspMatch

UNPUBLISHED = [("unknown", "unknown", "unknown")]

# The catalogues are fixed for a run, so the index is built once. One slot, held
# by identity: a different catalogues object starts a fresh index.
_index_slot = (None, {})


def prefix_index(catalogues, log_info):
    """
    {(provider, ip_version): {prefix_length: {network_int: {cidr}}}}

    An address is inside a prefix of length L exactly when masking it to L bits
    gives that prefix's network address, so a lookup probes one dict per distinct
    prefix length instead of scanning every prefix. An unparseable range is
    logged once, here, and skipped.
    """
    global _index_slot
    if _index_slot[0] is not catalogues:
        index = {}
        for provider, catalogue in catalogues.items():
            for cidr in [*catalogue.ipv4_ranges, *catalogue.ipv6_ranges]:
                try:
                    network = ipaddress.ip_network(cidr)
                except ValueError as error:
                    log_info(f"Error processing IP range {cidr}: {error}")
                    continue
                by_length = index.setdefault((provider, network.version), {})
                bucket = by_length.setdefault(network.prefixlen, {})
                bucket.setdefault(int(network.network_address), set()).add(cidr)
        _index_slot = (catalogues, index)
    return _index_slot[1]


def matching_prefixes(index, provider, address):
    """Every published prefix of one provider that contains the address."""
    bits, value = address.max_prefixlen, int(address)
    found = set()
    for length, bucket in index.get((provider, address.version), {}).items():
        shift = bits - length
        found |= bucket.get(value >> shift << shift, set())
    return found


def perform_csp_checks(domain_context, env_manager, final_ips, wildcard_verdict=None):
    """Write a record for every attribution of every address; True if any was new."""
    domain = domain_context.get_domain()
    catalogues = domain_context.get_catalogues()
    file_path = env_manager.output_files["standard"]["csp"]
    index = prefix_index(catalogues, domain_context.log_info)
    addresses = sorted({ipaddress.ip_address(ip) for ip in final_ips}, key=str)
    wrote_any = False

    for provider, catalogue in catalogues.items():
        for address in addresses:
            for prefix in sorted(matching_prefixes(index, provider, address)):
                attributions = catalogue.metadata.get(prefix) or UNPUBLISHED
                for region, service, border_group in sorted(attributions):
                    match = CspMatch(
                        domain,
                        str(address),
                        provider,
                        region,
                        service,
                        prefix,
                        border_group,
                        wildcard_verdict or "",
                    )
                    # Run-scoped, so the output file is never re-read.
                    if match in env_manager._csp_written:
                        continue
                    try:
                        with open(file_path, "a", encoding="utf-8") as file:
                            file.write(match.pipe() + "\n")
                    except OSError as error:
                        raise OutputWriteError(
                            f"Failed to write CSP attribution to {file_path}: {error}"
                        ) from error
                    env_manager._csp_written.add(match)
                    env_manager.records.append(match)
                    domain_context.log_info(match.pipe())
                    wrote_any = True

    return wrote_any
