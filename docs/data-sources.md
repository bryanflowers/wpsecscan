# Where WPSecScan's vulnerability data comes from

WPSecScan aggregates up to **8 public CVE sources** every night, merges them into
a single deduped feed, and ships it to users. No paid API is required. Per-source
counts are in the feed header; several sources currently return nothing (see
[Current status](#current-status)).

## How it works

```
┌─────────────────────────────────────────────────────┐
│  Nightly @ 02:00 UTC — GitHub Action on main        │
│  ┌─────────────────────────────────────────────┐    │
│  │  scripts/aggregate-cve-feed.py              │    │
│  │  ────────────────────────────────────────   │    │
│  │   1. Wordfence (currently returns nothing)  │    │
│  │   2. OSV.dev (Packagist)                    │    │
│  │   3. GitHub Security Advisories             │    │
│  │   4. Mitre CVE List V5 (recent year)        │    │
│  │   5. NVD National Vulnerability Database    │    │
│  │   6. WPVulnerability.com                    │    │
│  │   7. Patchstack public RSS                  │    │
│  │   8. CIRCL CVE-Search (EU mirror)           │    │
│  └────────────────────┬────────────────────────┘    │
│                       │ merge + dedupe              │
│                       ▼                             │
│  data-feed branch → vuln-db.json                    │
└────────────────────────┬────────────────────────────┘
                         │ raw.githubusercontent.com
                         ▼
┌─────────────────────────────────────────────────────┐
│  User's scanner — `wpsecscan db update`             │
│   1. Try aggregated feed (single round-trip)        │
│   2. Fall back to Wordfence direct (defence in depth)│
│   3. Fall back to OSV.dev (finds nothing in v2.9.1) │
│   4. Final fallback: embedded data/plugin_cves.json │
└─────────────────────────────────────────────────────┘
```

## The 8 sources

| Source | License | Free? | Rate limit | Coverage | URL |
|--------|---------|-------|-----------|----------|-----|
| Wordfence Intelligence | n/a | n/a | n/a | The aggregator sends no key and currently gets nothing | n/a |
| **OSV.dev** (Packagist) | CC-BY-4.0 (Google open-source) | ✓ fully free | None | A fixed list of 20 popular plugins | https://api.osv.dev/v1/query |
| **GitHub Security Advisories** | CC BY 4.0 | ✓ fully free | 5,000/hr; needs a token | The newest 500 advisories, filtered to Composer packages (not only WordPress ones) | https://api.github.com/graphql |
| **Mitre CVE List V5** | CVE Program Terms of Use | ✓ fully free | GitHub API limit | A sample of this year's CVEs that mention WordPress | https://github.com/CVEProject/cvelistV5 |
| **NVD National Vulnerability Database** | CC0 (US gov public domain) | ✓ fully free | 5 req/30s anonymous, 50/30s with free key | NVD-enriched CVEs with CVSS + CPE | https://services.nvd.nist.gov/rest/json/cves/2.0 |
| **WPVulnerability.com** | CC0 1.0 | ✓ fully free | None published; one request per run | Nothing: the address that is asked no longer exists | https://www.wpvulnerability.com/json/wp-plugin.json |
| Patchstack public RSS | Their public RSS at /database/feed was discontinued (returns HTML); we keep the fetcher in case they restore it | discontinued | — | 0 entries currently | https://patchstack.com/database/feed |
| **CIRCL CVE-Search** | EU public service, free | ✓ fully free | Soft rate-limit (per IP, varies) | Recent CVEs filtered for WP relevance | https://cve.circl.lu/api/last/100 |

The aggregator attempts all 8 every night; sources that fail return 0
entries gracefully and the run continues.

## Current status

Read in the live feed on 28 December 2026 (730 entries after merge):

| Source | Entries | What they are |
|--------|--------:|---------------|
| NVD | 500 | CVEs from 2004 to 2014 only |
| Mitre CVE List V5 | 174 | CVEs of the year that mention WordPress; they name no fixed version |
| GitHub Security Advisories | 46 | other PHP packages, not WordPress |
| OSV.dev | 10 | popular WordPress plugins |
| Wordfence | 0 | API withdrawn |
| WPVulnerability.com | 0 | fetch fails |
| Patchstack public RSS | 0 | feed discontinued |
| CIRCL CVE-Search | 0 | no WordPress entries in `last/100` |

The feed replaces the scanner's built-in list with 26 entries; it does not add to it.
What this means for your scan is written at https://wpsecscan.com/docs/#cve-feed.

To see the current numbers, read the header of the live feed
(`https://raw.githubusercontent.com/bryanflowers/wpsecscan/data-feed/vuln-db.json`)
or run `wpsecscan db source-stats`.

## Run the aggregator yourself

In a source checkout. On Linux and macOS, outside a virtual environment, type `python3`.

```bash
# Anyone can run it. It writes a vuln-db.json in the same format as ours;
# the entries depend on your tokens and the time of the run.
python scripts/aggregate-cve-feed.py --out vuln-db.json

# Skip individual sources (e.g. if NVD is rate-limiting you):
python scripts/aggregate-cve-feed.py --skip-source nvd,mitre

# Dry-run to see per-source stats without writing the file:
python scripts/aggregate-cve-feed.py --dry-run
```

Optional environment variables:

| Env var | Effect |
|---------|--------|
| `GITHUB_TOKEN` | Needed for GitHub Security Advisories, which return nothing without it; also sent with the CVE list requests |
| `NVD_API_KEY` | Raises NVD limit from 5/30s → 50/30s (key is free; request at https://nvd.nist.gov/developers/request-an-api-key) |
| `WPSECSCAN_AGGREGATED_FEED_URL` | Read by the scanner, not this script: full URL of the vuln-db.json file the scanner should download |

## How users get the data

By default `wpsecscan db update` does this:

1. Tries the aggregated feed first (single round-trip)
2. Falls back to Wordfence direct if our feed returned nothing (the Wordfence API has been withdrawn, so this step currently yields nothing)
3. Falls back to OSV.dev if both of the above came back empty (in v2.9.1 this finds nothing, because it asks for package names that OSV does not know)
4. Final fallback: embedded `wpsecscan/data/plugin_cves.json`

The schedule for automatic updates is set when the user runs
`wpsecscan schedule install` (pip install): daily at 02:00, local time.

## Inspect the breakdown

```bash
wpsecscan db source-stats
```

prints the per-source contribution to your local cache, the total after
dedup, and the cache age and path. The numbers depend on the day's feed;
see [Current status](#current-status) for a dated snapshot.

## Privacy + governance

- **Zero telemetry from the aggregator** — it pulls from public sources,
  nothing flows back about who ran it.
- **Audit trail** — every nightly aggregation is a git commit on the
  `data-feed` branch. View history at
  https://github.com/bryanflowers/wpsecscan/commits/data-feed
- **Attribution** — the feed names the source of each entry in a `source`
  field; the scanner's local cache keeps only per-source counts.
- **Forkable** — set `WPSECSCAN_AGGREGATED_FEED_URL` to your fork's
  `data-feed` branch raw URL; ship your own.
- **No paid service is needed**. `WPSECSCAN_PATCHSTACK_TOKEN` adds nothing in v2.9.1.

## Last verified

The entries per source were last read on 28 December 2026 (see Current status). The
licences of GitHub Security Advisories, the CVE List and WPVulnerability.com and the
rate limit of OSV.dev were read on 29 December 2026. The other license, rate-limit
and auth details in the table above were last verified in May 2026 and may have
changed.
Source-list URLs may shift over time; the aggregator script
fails-soft (one source error doesn't abort the run) so a temporary
outage of any single source degrades but doesn't break the feed.
