# Changelog

## 4.0.1

### Fixes

- A CNAME whose target exists is no longer reported as a dangling CNAME or an NS takeover.
- A takeover candidate whose address lookups time out or return SERVFAIL is retried.
- An address found on an early attempt is kept when later attempts fail.
- The fallback resolver is asked for an address family that is still missing on the last attempt.
- A wildcard zone whose probes keep failing is given up after three rounds, and no longer holds up
  other zones.
- A Latin-1 or cp932 console no longer fails a finished run or cuts its summary short: characters it
  cannot show are replaced.
- The pinned Azure file is dated by its publication and announced on standard error.
- Evidence for a finding is collected once, however often the host is retried.

### Correction

- 4.0.0 noted a change to the secret scan on a repository's first push. The scan now runs on pull
  requests and weekly, not on push.

## 4.0.0

Output file names and the fields in the JSON documents are unchanged. What a run accepts, finds and
records is not: check anything that compares results with 3.x.

### Breaking changes

- A missing or invalid configuration file, a named file that does not exist, or a missing domains
  file now ends the run with a message. So does `--retries` below 0, or `--max-threads` or
  `--timeout` below 1. Before, some of these carried on and reported success.
- The default `config.json` is the one beside `resolver.py`, not the one in the current folder.
- Input names are lower-cased and lose surrounding spaces and a trailing dot. Underscores are
  allowed, so names that were silently skipped are now resolved. Skipped lines are counted on
  standard error.
- Takeover checks run after any lookup error, not only NXDOMAIN, so a run can report more
  candidates.
- `takeover_candidates_*.txt`: one `NS_TAKEOVER` line for each dead nameserver, not only the first.
  A SERVFAIL counts only if it persists through the retries.
- A `|` or control character in a name is written as `\x7c`, `\x0a` and so on.
- Takeover patterns ignore case and the shipped ones match the end of the name only, so some targets
  change category. A custom configuration with an unusable pattern is refused.

### Behaviour changes

- A host whose processing fails on every attempt is listed as unresolved.
- A host with one failing lookup (A or AAAA) is retried, then noted as a partial result. It can
  appear in both the resolved and the unresolved results.
- A DNS error on a CNAME target no longer records the host as dangling on itself.
- A retried host's findings are recorded once.
- IPv4-mapped IPv6 addresses no longer lose a host's cloud matches.
- A failed wildcard probe is retried and no longer read as "no wildcard". IPv6-only wildcards are
  detected.
- Evidence file names are sanitised, with a short hash added where needed. Evidence collection works
  without configured nameservers, and its failure no longer stops the run.
- A truncated provider download falls back to the cache. For Azure, a fresh cache is now used before
  the pinned file, and the pinned file is never cached.
- Each run gets its own output folder (`_2`, `_3` and so on within the same second).
- The summary is printed after the manifest is written, so a closed pipe cannot undo a run.
- The banner is skipped on consoles that cannot print it.
- `--timeout` allows each nameserver its turn in the fallback resolver, so a failing name can take
  longer.
- `helper/crtsh_domains.sh` retries a cut-off reply and keeps underscore and `xn--` names.

### Lambda

- A run near the 15-minute limit is stopped 60 seconds early and published with a `failed` manifest.
- The S3 invoke permission is limited to the deploying account. Apply the Terraform to get it.

### Project

- Added the PolyForm Noncommercial 1.0.0 licence, and authorised-use terms in the README.
- Python 3.11 or later is now stated as the minimum.
- Removed old planning documents, the matcher benchmark, the example zone file and the contract
  example files. The JSON Schemas in `contracts/` remain.
- The secret scan passes on a repository's first push. Not so: the scan runs on pull requests and
  weekly (see the 4.0.1 correction).

## Earlier releases

- **3.0.0:** `NS_TAKEOVER` records gained a fourth field (`nameserver`), `external_ip` became opt-in
  and the pipe files are sorted.
- **2.0.0:** `csp_matches_*.txt` moved to structured fields, `WILDCARD_ZONE|` was added, and
  takeover records gained the hop count and chain.
