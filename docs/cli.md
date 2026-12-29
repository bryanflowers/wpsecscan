# CLI flag reference

`wpsecscan --help` is authoritative — this page is for browsing.

## Targets

| Flag | Purpose |
|------|---------|
| `URL` (positional) | Single site URL, e.g. `wpsecscan https://yoursite.com --quiet` |
| `--file FILE` | One URL per line, each with `https://` (`#` comments OK) |
| `--demo` | Write sample reports with made-up findings; no check runs |
| `--dry-run` | Print default checks (only the first 20 by name) and a count, then exit without HTTP requests |

Before a first scan, read [first-scan.md](first-scan.md#before-you-scan): two default checks need care.

## Check selection

| Flag | Purpose |
|------|---------|
| `--aggressive` | Enable aggressive (active-payload) checks. Without recorded ownership they are skipped (below) |
| `--owned` | Mark this target as owned / authorised for this run |
| `--prove` | Send extra read-only requests for SQL injection and SSRF findings; the result is a hint, not proof (needs `--aggressive`; see [proof](proof.md)) |
| `--deep-throttle` | Add the deep login-throttle mapping check |
| `wpsecscan only CHECK_ID URL` | Run just one check against a URL |
| `wpsecscan check disable ID` / `enable ID` | Persistently skip / re-enable a check |
| `wpsecscan check list [--json]` | List the check inventory |

### Owned targets

Without recorded ownership the aggressive checks are skipped. Three
ways to mark a target as owned, in precedence order: `--owned` on the command
line, the `WPSECSCAN_OWNED_TARGETS` environment variable (comma-separated
hosts, `*.example.com` for subdomains), or the owned-targets list managed with
`wpsecscan owned add <host>` / `remove` / `list`. At a terminal prompt, typing
YES also gives consent for that run.

## Auth

| Flag | Purpose |
|------|---------|
| `--auth-user U` | Username for authenticated scan |
| `--auth-pass P` | Password (cookie-login flow) |
| `--auth-app-password P` | WP Application Password; reads the user list only (see [auth](auth.md)) |
| `--auth-totp CODE` | 2FA code; do not count on it (see [auth](auth.md)) |
| `--companion-token T` | Use the WP companion plugin token |

## Output

| Flag | Purpose |
|------|---------|
| `--out PATH` | Output directory, or a file name with an extension (default: current directory). With `--file` give a directory |
| `--format F[,F...]` / `--output` | `json`, `html`, `csv`, `md`, `xlsx`, `sarif`, `burp`, `docx`, `exec-pdf` |
| `--json-only` / `--html-only` | Write only the JSON or only the HTML report |
| `--csv`, `--sarif`, `--md`, `--xlsx` | Also write that format |
| `--burp-export`, `--exec-pdf`, `--docx` | Burp-style scope list in XML (loading it in Burp is not tried), one-page executive summary (PDF with reportlab, otherwise HTML), Word report (`.docx` with python-docx, otherwise RTF). Excel and `.docx` fail when a finding quotes a binary file |
| `--sbom OUT.json` | Write a CycloneDX list of the Python packages installed beside the scanner and exit (no scan) |
| `--quiet` | Show no findings in the terminal (still writes report files). In v2.9.1 a normal WordPress site needs it: without it the scan stops before it writes a report ([first-scan](first-scan.md#cli)) |
| `--tldr` | One-line score and finding count |
| `--ai-explain-for AUDIENCE` | AI text for high and critical findings in the Markdown, CSV and auditor PDF reports |

`wpsecscan emit FORMAT REPORT.json` writes 14 more export formats from a
saved JSON report.

## Compliance

JSON and HTML reports include PCI DSS 4.0, NIST 800-53 and ISO 27001
mappings. With `WPSECSCAN_COMPLIANCE_FRAMEWORK` set (`hitrust`, `cmmc`,
`nist_csf`, `cis_v8`, `iso_27001_2022`), a scan adds one note that the mapping
is loaded. `wpsecscan compliance audit URL --framework F`, where F is soc2,
iso, pci, nist, hitrust, cmmc, cis or csf, lists the mapped checks against a
saved scan. See [compliance.md](compliance.md).

## AI

All AI is opt-in via env vars (see [ai.md](ai.md)). Override:

| Setting | Purpose |
|---------|---------|
| `WPSECSCAN_NO_AI=1` | Switches off `--ai-explain-for`, `--ai-fix-pr-diff` and the other `ai_assist` helpers; `ai-triage` and `ai-agent` ignore it |

## CI gating

| Flag | Purpose |
|------|---------|
| `--fail-on LEVEL[,LEVEL]` | Exit with code 2 if any finding is at or above this severity. With `--tldr` on one site the code is 1, and only a single level works (a list counts as `high`) |
| `--baseline BASELINE.json` | Print NEW / RESOLVED findings against a saved report (nothing with `--json-only`, `--format json` or `--tldr`) |

## Misc

| Flag | Purpose |
|------|---------|
| `--user-agent UA` | Override default UA |
| `--concurrency N` | Concurrent requests per host (default 10) |
| `--timeout SECONDS` | Per-request timeout (default 15) |
| `--profile NAME` | Load a named profile saved in the GUI |
| `--debug` | Verbose internal logging to `~/.wpsecscan/logs/` |
| `--version` | Print version |

## Subcommands

`wpsecscan --help` lists every subcommand. Common ones:

| Subcommand | Purpose |
|------------|---------|
| `wpsecscan sites add/list/scan/remove` | Manage the persistent site list |
| `wpsecscan schedule install/uninstall` | Weekly scan of `--weekly` sites and daily database update (pip install) |
| `wpsecscan digest ...` | Saves digest settings; sending does not work in this version |
| `wpsecscan owned add/remove/list` | Manage the owned-targets list |
| `wpsecscan push PROVIDER REPORT.json` | Hand a saved report to one of 16 integrations. Only `defectdojo` gets all of it, as SARIF. `shortcut`, `plane` and `wiz` get the high and critical findings (`wiz` posts them without a login to an address you give); `circleci`, `azure-devops`, `buildkite`, `chat`, `hosting` and `automation` a short summary; Datadog refuses what `datadog` sends, because a required field is missing; `gitlab-ci` and `nuclei` write local files (Nuclei refuses the files of `nuclei`, because they name no author), `osv-enrich` and `exploitdb-xref` save nothing, `sentry` only reads your releases |
| `wpsecscan ai SUB ...` | AI helpers (`remediation`, `plan`, `drift` and `waf-rule` are always skipped) |
