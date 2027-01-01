# AGENTS.md — orientation for AI agents working on DNSResolver

Read this before changing anything. It records what the tool is *for*, which is not
obvious from the code, plus the conventions and traps that have already cost time here.

---

## 1. What this tool is for

DNSResolver is passive DNS reconnaissance for offensive security. It takes a flat list of
authorised candidate domains and **produces targets** for a separate multi-cloud allocation
pipeline. Cloud-address attribution is the primary job; takeover observations are secondary.

**Primary — A and AAAA records resolving into cloud IP space.** This is the differentiator
and the part that is easy to under-value when reading the code.

**Secondary — dangling CNAME and NS takeover observations.** These are retained for a
different consumer but must never be mixed into the actionable address-allocation feed.

### Why Job 2 is the interesting one

With a dangling CNAME you can *read the intent from DNS* — the target names a service
(`foo.s3.amazonaws.com`) and you can reason about whether it is claimable.

With a bare A record you cannot. `1.2.3.4` says nothing. If that address is an AWS Elastic
IP that the owner released, whoever allocates it next controls what is served for that
hostname — but **DNS gives you no signal that this is the case**. The only way to find out
is to churn IP allocation in that provider and region until you are handed the address.

So the tool's job is to answer: *which A records land in cloud ranges worth grinding, and
where?* That makes provider + region + service the essential payload, not decoration.

### This tool does not claim anything

It **identifies and hands off targets**. The allocation grinding is a separate tool. That
boundary is deliberate:

- Do not add claiming, allocation, or any cloud-provider API calls here.
- Do not encode per-mechanism heuristics about what is "claimable". Surface the provider's
  own published metadata faithfully and let the operator judge.
- The output files are therefore **machine-readable interfaces**, not prose reports. Treat
  their formats as contracts — see §4.

### Scope boundary (firm)

DNS only. **No HTTP/HTTPS requests, no TLS inspection, no port scanning, no screenshots.**
Confirming a takeover needs an HTTP fetch; that belongs to a different tool. This keeps
DNSResolver passive, dependency-light, and safe to run broadly. Do not cross this line even
when it would resolve an ambiguity — several known limitations exist *because* of it, and
they are accepted trade-offs, not bugs. See §7.

---

## 2. Architecture

```
resolver.py            CLI entry point ────┐
lambda_handler.py      Lambda entry point ─┴─► run(env_manager) — shared async pipeline
```

The Lambda entry point removed in v3.0.0 has been reintroduced. It adapts versioned S3 input and output around the shared
DNS-only pipeline; the CLI and JSON contracts remain unchanged. A
Terraform root deploys it through the module in `terraform/`.

| Module | Responsibility |
|---|---|
| `classes/environment_manager.py` | CLI environment: argparse glue, logging, domain file I/O. `fetch_external_ip()` is a module-level seam so the class can be built without a network. |
| `classes/config_resolver.py` | Parses CLI args, merges `config.json`. CLI always wins. |
| `classes/records.py` | Frozen record dataclasses (`Resolution`, `CspMatch`, `Dangling`, `NsTakeover`, `Unresolved`). Each `.pipe()` returns exactly the line its output file holds. `env_manager.records` keeps them in memory; the JSON publishers and the run summary read records, never the pipe files. |
| `classes/output_manager.py` | Builds the timestamped output tree; appends via `write_to_file` |
| `classes/dns_handler.py` | Async resolution. Queries **A and AAAA concurrently**; a domain is unresolved only when *both* fail. aiodns primary, dnspython second opinion. |
| `classes/takeover_detector.py` | Dangling CNAME + NS takeover, depth-limited CNAME chain following |
| `classes/wildcard_detector.py` | Per-zone wildcard detection via random-label probes, cached per zone |
| `classes/domain_categoriser.py` | Regex classification of CNAME targets against `config.json`. **First match wins** — order is specific → general. |
| `imports/cloud_ip_ranges.py` | Fetches AWS/GCP/Azure published ranges. Azure uses a three-stage fallback (live scrape → local cache → pinned URL). |
| `imports/cloud_service_provider_checks.py` | Matches resolved IPs to provider ranges; writes the handoff records |
| `imports/domain_processor.py` | Per-domain orchestration |
| `classes/run_summary.py` | End-of-run operator summary |
| `classes/markdown_report.py` | `render(targets, observations, manifest)`: the `run-report.md` view, built only from the published JSON documents |

Concurrency is `asyncio.gather` under a `Semaphore` (`--max-threads`). Failed domains are
collected and retried up to `--retries` times.

---

## 3. Two correctness rules that were learned the hard way

Both were shipped bugs. Do not reintroduce them.

**A takeover candidate requires an actual CNAME.** A name that simply does not exist
(NXDOMAIN, no CNAME) has nothing dangling to claim. It must be reported as *unresolved*,
never as a candidate. On a real enumeration, where most guessed names do not exist, flagging
every dead name buries the findings the tool exists to surface.

**`self_referential` only applies at recursion depth > 0.** The check compares the current
name against the original, which is trivially true on entry. Gating on depth is what makes
it mean "a CNAME chain looped back", which is the only case it should describe.

---

## 4. Output contracts

Everything lands in a timestamped directory under `--output-dir`. **These are interfaces
consumed by other tooling — changing a format is a breaking change.**

| File | Format |
|---|---|
| `resolution_results_*.txt` | `domain\|ip1\|ip2\|…` — IPv4 first, then IPv6. May be prefixed `WILDCARD\|` (confirmed catch-all) or `WILDCARD_ZONE\|` (zone answers for anything; these addresses were not sampled). |
| `takeover_candidates_*.txt` | `DANGLING\|origin\|target\|category\|recommendation\|evidence\|hops\|chain` — chain is the full CNAME path (`a -> b -> c`). Plus `NS_TAKEOVER\|origin\|domain\|nameserver`: `nameserver` is the NS host whose address lookup returned NXDOMAIN or SERVFAIL, or `-` where the name has NS records but no address records (no nameserver implicated). **Breaking:** NS_TAKEOVER went from 3 fields to 4 in v3.0.0. |
| `csp_matches_*.txt` | One record per matched address: `domain\|ip\|provider\|region\|service\|prefix\|border_group`, carrying the same `WILDCARD\|`/`WILDCARD_ZONE\|` prefix where it applies. |
| `unresolved_results_*.txt` | Domains that failed all retries |
| `run-report.md` | A view of the JSON documents, written when `--format` is `md` (the default). **Not a contract**: the layout may change without a major bump, and nothing may parse it. Never put anything in it that is not in the JSON |
| `environment_results_*.json` | Run metadata (command, external IP, Docker status). `external_ip` is `null` unless `--record-external-ip` is set |
| `evidence/dns/` | `dig`/`nslookup` capture per flagged domain, when evidence is enabled (`--evidence` or `"evidence": true` in `config.json`; off by default) |

Line order in the four pipe files is sorted (by full line text) and stable: identical input
yields byte-identical files under any hash seed or completion order. During a run lines are
appended as they are found; when every domain has finished each file is rewritten sorted
(atomically), before the JSON documents are published. Consumers must still not depend on
more than stability.

The prefix convention (`WILDCARD|`, `WILDCARD_ZONE|`, `DANGLING|`, `NS_TAKEOVER|`) is the house
style for tagging a line's type while keeping untagged lines backward compatible. Follow it.

These formats changed in **v2.0.0** and the bump was major precisely because they are contracts.
A separate tool consumes them.

The provider-aware JSON interface is specified in
the JSON Schemas under [`contracts/`](contracts/). The publisher tests validate the
published documents against them.

---

## 5. Environment and tooling

```bash
python3.12 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements-dev.lock
```

**Before pushing**, run what CI runs (`.github/workflows/ci.yml`):

```bash
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/pytest --cov=classes --cov=imports --cov-fail-under=95
```

---

## 6. Conventions and traps

**Branches, commits and pull requests**

- Branch from the latest `main` (`fix/`, `feat/`, `docs/`, `ci/`, `chore/`, `test/`), one logical
  change per pull request.
- Conventional commit titles, squash merge, never push directly to `main`.
- Do not rebase a branch that has been pushed: merge `main` into it.
- Do not commit or push unless the maintainer asked for it.
- Touch only what the change needs; report unrelated problems rather than fixing them.

**Versions and releases**

- `VERSION` and `version.py` must agree; a baseline test enforces it.
- Do not bump the version in individual pull requests: bump once per release.
- Do not create tags during normal work. A release is a `vX.Y.Z` tag plus a GitHub release with
  notes.
- A change that breaks an output file or a command-line option is a major version.

**Safety**

- Secret scanning (gitleaks and TruffleHog) is strict. Fix a finding, or suppress a proven false
  positive narrowly with a written reason: never bypass or remove the check.
- Do not put real organisation, client or target names in code, comments, commits or documents.
  Use `example.com`.
- Run the tool only against domains you are authorised to test.

**Repository settings**

- Branch protection requires the status check `test`, which includes the gitleaks and TruffleHog
  steps. This is a *job* name: requiring a workflow name blocks every pull request.
- Do not write `owner/repo#123` for another repository: it creates a cross-repository link.

---

## 7. Known limitations (accepted, not bugs)

- **Resolution covers A and AAAA only.** Hosts reachable solely by other record types read
  as unresolved.
- **Classification is first-match-wins.** An unmatched CNAME target is reported `unknown`
  rather than guessed at.
- **Wildcard detection cannot separate a real host from a catch-all** when the host shares
  the wildcard's addresses. Shared hosting is the common case: a live site and a fabricated
  name under the same platform return byte-identical DNS. Distinguishing them needs an HTTP
  request, which §1 rules out. The flag means *"resolution proves nothing in this zone"*,
  not *"this host does not exist"*.
- **Inside a catch-all zone, a real host cannot be told from the wildcard.** Everything
  resolves, so resolution carries no information. Two verdicts are reported rather than one
  guess: `WILDCARD` (addresses matched those the probe observed — a confirmed catch-all) and
  `WILDCARD_ZONE` (the zone answers for anything, but these addresses were not sampled).

  This replaced a single address-level test that silently missed catch-alls behind large
  rotating fleets: two probes see only part of the rotation, so a later name landed outside
  the observed set and was reported as a clean result. Whether a **zone** is wildcarded is always
  knowable; whether a **particular answer** came from it often is not, and the output says which.
- **Range matching is indexed** by prefix length and masked network address. Every overlapping
  prefix is still returned: a test in `tests/test_cloud_service_provider_checks.py` checks the
  index against a linear scan.

---

## 8. Testing standards

- **No test may perform a real DNS query or HTTP request.** Mock `aiodns`, `dns.resolver`,
  `requests`, `urlopen`. Follow the patterns in `tests/conftest.py` and
  `tests/test_dns_handler.py`.
- **Assert outcomes, not execution.** A test that only proves code "ran without raising" is
  worse than no test, because it reads as coverage. Assert the classification string, the
  precedence result, the graceful return value.
- **Coverage only goes up.** CI enforces a floor of 95% (`--cov-fail-under=95` in `ci.yml`); raise it when coverage rises, never lower it. Currently ~97%.
- **Every bug fix gets a regression test.**

Unit tests confirm the logic you thought of; they cannot tell you the premise was wrong. For
changes to resolution or classification, also run the tool against domains you are authorised to
test.

---

## 9. Provider metadata

All three providers publish region and service metadata:

| Provider | Publishes | Now captured as |
|---|---|---|
| AWS | `ip_prefix`, `region`, `service` | region, service |
| GCP | `ipv4Prefix`/`ipv6Prefix`, `service`, `scope` | scope → region, service |
| Azure | `addressPrefixes`, `region`, `systemService` | region, systemService → service |

Fetchers return `(ipv4, ipv6, metadata)` where metadata maps CIDR → `(region, service)`.
`ProviderCatalogue` carries it and the matcher reads it through `describe(catalogues, provider, cidr)`. Each matched address is written as
one handoff record:

```
domain|ip|provider|region|service|prefix|border_group
```

Fields are taken verbatim from the provider; where none is published they read `unknown`
rather than being inferred. The tool does not judge what is claimable — §1 applies.
