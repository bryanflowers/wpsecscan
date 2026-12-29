# WPSecScan

[![tests](https://github.com/bryanflowers/wpsecscan/actions/workflows/tests.yml/badge.svg)](https://github.com/bryanflowers/wpsecscan/actions/workflows/tests.yml)
[![CVE feed](https://github.com/bryanflowers/wpsecscan/actions/workflows/cve-feed.yml/badge.svg)](https://github.com/bryanflowers/wpsecscan/actions/workflows/cve-feed.yml)
[![license](https://img.shields.io/github/license/bryanflowers/wpsecscan)](LICENSE)
[![release](https://img.shields.io/github/v/release/bryanflowers/wpsecscan)](https://github.com/bryanflowers/wpsecscan/releases/latest)
[![downloads](https://img.shields.io/github/downloads/bryanflowers/wpsecscan/total)](https://github.com/bryanflowers/wpsecscan/releases)
[![python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![PyPI](https://img.shields.io/pypi/v/wpsecscan)](https://pypi.org/project/wpsecscan/)
[![Sigstore signed](https://img.shields.io/badge/Sigstore-signed-blueviolet)](docs/verify-release.md)

> **⚠ AUTHORIZED USE ONLY**
>
> WPSecScan is a defensive security tool. Use it **only** on sites you own
> or sites whose owner has given you **written permission** to test.
> Unauthorised scanning is illegal in most jurisdictions (e.g. the US
> Computer Fraud and Abuse Act, the UK Computer Misuse Act 1990, and
> national laws under EU Directive 2013/40/EU). The maintainers accept no
> liability for misuse. By using this software you confirm you have the
> required authorisation for every target you scan.

**Open-source (AGPLv3) WordPress vulnerability scanner that runs on your own machine.**

294 checks (31 of them aggressive) plus an `authenticated` check that runs
when you supply credentials. The aggressive checks are left out unless you ask
for them and say that you own the target or may test it (see [Safety](#safety)).

This README describes the code of v2.9.1. Some checks and commands do less than
their name says: read the [known limits](https://wpsecscan.com/docs/#known-limits)
before you rely on a clean report.

## What a default scan sends

A default scan is not passive: besides page requests it sends up to 16 wrong
logins to the login page (5 of them as `admin`), one XML-RPC request that holds
50 more login attempts, attack test strings such as a script tag, false host
names to your home page, POST requests such as fake payment notices, and write
methods such as PUT and DELETE. It also asks for about 100 files that should be
secret, such as `.env` and database backups, tries to connect to 24 service
ports of the server, such as SSH, databases and Redis, and asks outside
services about your site.

Against a small test shop we counted about 1,050 requests in one scan. A login
limiter or firewall on your site may block your address for a while.

Every scan also asks for cloud buckets with names guessed from your address, which can
belong to strangers. Two more default checks can do more than you expect. Switch them off
first if one of these fits your site:

- **Your address ends in two short parts, or is a free subdomain** (for example
  `shop.example.co.uk` or `myblog.wordpress.com`). The `subdomains` check takes
  the last two parts as your domain, so it looks up `co.uk` and requests up to
  25 hosts that belong to other people:
  `wpsecscan check disable subdomains`. A few other checks still look up that domain,
  and `email_security_deep` requests one host of it. Ignore what they report about it.
- **Your site publishes an OpenAPI file.** The `openapi_scanner` check calls up
  to 50 of the listed routes with the listed method, DELETE included, and a route that is
  written as a full address on another host is called there:
  `wpsecscan check disable openapi_scanner`

Run the scanner from a folder you control. On the command line, a file named
`.wpsecscan.toml` in the current folder is loaded without asking, and it can switch on
aggressive mode and the ownership consent. The GUI does not read it.

## Install

### Option A: pip (any platform with Python 3.10 or later)

```bash
pip install wpsecscan
wpsecscan --version
```

Homebrew, Debian (from 12) and Ubuntu (from 23.04) refuse `pip install` outside a virtual
environment. There, install [pipx](https://pipx.pypa.io/) first and use
`pipx install wpsecscan`, or make a virtual environment first.

Optional extras, for example `pip install "wpsecscan[yaml]"` (after a pipx install:
`pipx install --force "wpsecscan[yaml]"`):

| Extra | For |
|-------|-----|
| `[pdf]` | PDF output (reportlab); without it the executive report is an HTML file |
| `[browser]` | the headless DOM-XSS check (Playwright; also run `playwright install chromium`; for pipx or Linux see [docs/install.md](docs/install.md)) |
| `[yaml]` | YAML files: daemon config, policy, workflows and your own templates |
| `[ui]` | the tray icon of the GUI (Python 3.10 to 3.14) |
| `[ops]` | redis, for the `wpsecscan worker` URL queue |
| `[all]` | all extras listed in `pyproject.toml` except `test` (Python 3.10 to 3.14) |

### Option B: Windows binaries

Download `wpsecscan.exe` (command line) and `wpsecscan-gui.exe` (graphical
interface), about 22 MB each, from the
[latest GitHub release](https://github.com/bryanflowers/wpsecscan/releases/latest).
They need no Python, no installer and no admin rights.

The binaries have no Windows code signature, so SmartScreen may warn that the
publisher is unknown. Each release from v2.2.0 on carries `SHA256SUMS.txt`,
Sigstore `.sig`/`.pem` files and a CycloneDX SBOM. The SBOM lists the packages of
the computer that signed the release, not the contents of the `.exe`.
[docs/verify-release.md](docs/verify-release.md) shows how to check a download.

### Option C: build the binaries

Needs Python 3.10 to 3.13. In PowerShell, in the project folder (if Windows refuses to run
scripts, first run `Set-ExecutionPolicy -Scope Process Bypass`):

```powershell
.\build.ps1
```

The script makes a virtualenv in `.venv\`, installs the project and PyInstaller,
and writes `dist\wpsecscan.exe` and `dist\wpsecscan-gui.exe`.

### Option D: run from source

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[test,yaml]"
python run.py https://your-wp-site.com --quiet    # command line
python run_gui.py                                 # graphical interface
pytest -q
```

The `Dockerfile` in this repository is for building an image yourself. No image
is published.

---

## First scan

Give the final address of your site. The scanner does not follow redirects: if
`example.com` sends visitors to `www.example.com`, scan the `www` address. Otherwise most
checks read only an empty redirect and find nothing, and some report critical or high
findings that are not real.

### Command line

**Add `--quiet` to every scan.** In v2.9.1 the scan of a normal WordPress site otherwise
stops with `FATAL: closing tag '[/wp-login.php]' ...` and writes no report: WordPress sets
its login cookie without a SameSite flag, and the terminal output cannot show that finding.
With `--quiet` the reports are written and the terminal shows no findings. The graphical
interface is not affected.

```powershell
# HTML and JSON report in the current folder
wpsecscan https://your-wp-site.com --quiet

# Another folder: it must be inside the current folder or your user folder
wpsecscan https://your-wp-site.com --quiet --out reports\

# JSON only
wpsecscan https://your-wp-site.com --quiet --json-only

# Several sites from a file, five at a time; write each address with https://
wpsecscan --file my-sites.txt --quiet --site-concurrency 5 --out reports\

# With the aggressive checks (SQL injection, XSS, SSRF and others)
wpsecscan https://your-wp-site.com --quiet --aggressive --owned

# With a login; "-" asks for the password
wpsecscan https://your-wp-site.com --quiet --auth-user admin --auth-pass -

# With a WPScan API token for more plugin CVE data
wpsecscan https://your-wp-site.com --quiet --wpscan-token <KEY>

# See a sample report with made-up findings; no check runs
wpsecscan --demo
```

**Exit codes**: `0` = nothing above low · `1` = medium findings · `2` = critical or
high findings · `130` = Ctrl+C. An error can also end with 1 or 2. A site that
cannot be reached still gets a report with a score, and exit code 0 with `--fail-on critical`
or `high`: read the report before you trust a green result.
With `--fail-on critical|high|medium` a finished scan ends with 2
when a finding is at least that severe, and with 0 when none is. With `--tldr` a scan of
one site ends with 1 when a finding is at least as severe as `--fail-on` (one level only;
without it, high), otherwise with 0.

### Graphical interface

1. Start `wpsecscan-gui.exe` (or `wpsecscan-gui` after a pip install). On Linux, and with
   Python from Homebrew, first install Tk: `python3-tk` (Debian, Ubuntu) or `python-tk`
   (Homebrew).
2. Paste the address into the URL field and click **Scan**.
3. Click a finding in the tree to read its evidence and remediation. Findings of
   39 checks also show example attacker commands, but not with "Group by OWASP" on. <!-- claims-check: ignore -->
4. The **Risk Score** badge shows 0 to 100. HTML and JSON reports are saved in
   `~/.wpsecscan/reports`.

---

## What it checks

[FEATURES.md](FEATURES.md) lists every check with its known limits, and
[docs/checks/](docs/checks/README.md) has one page per check. In short:

- **Versions and users**: WordPress core, plugins and themes linked from your pages, with
  versions (the version of a plugin can be wrong); user
  names through `?author=` and the REST API. A site that hides its core version but keeps
  `readme.html` is wrongly reported as outdated.
- **Exposed files**: `.env`, `wp-config.php.bak`, `.git/config`, `debug.log`,
  backup files, phpinfo, Adminer and others; WebDAV and OPTIONS methods;
  debug, test, staging and preview parameters.
- **Login**: `wp-login.php`, XML-RPC methods and `system.multicall`, rate limit,
  OAuth2/OIDC discovery. Checks for SAML and JWT exist, but normally find nothing on WordPress.
- **Transport and headers**: certificate expiry, a missing TLS 1.3, HSTS, CSP,
  X-Frame-Options, Referrer-Policy, Permissions-Policy, cookie flags. That a server still
  accepts old TLS versions is normally missed.
- **APIs**: REST namespaces and write methods, WPGraphQL introspection, CORS
  including the `null` origin.
- **Surroundings**: WAF and CDN detection, SPF, DMARC and DKIM (for an address such as
  `shop.example.co.uk` it looks at `co.uk`), security.txt,
  certificate-transparency subdomains, public S3 buckets, source maps,
  JavaScript library versions, missing SRI hashes. Source maps and library versions are
  mostly missed on WordPress, which adds `?ver=` to the addresses.
- **Known CVEs** of plugins (those of WordPress core and themes are not matched): installed
  versions against a local list. The program ships a list with 26 entries; `wpsecscan --update-db`
  replaces it with the aggregated feed, which lacks 23 of them. See
  [what the feed held on 28 December 2026](https://wpsecscan.com/docs/#cve-feed). JSON report
  files add CISA KEV and EPSS data, except for CVEs that only WPScan reports; REST API
  results do not have them.
- **Aggressive** (`--aggressive`, with consent): SQL injection, reflected XSS,
  open redirect, template injection, path bypass, 10 well-known default logins,
  307 exploit signatures, DOM-XSS in a headless browser (needs Playwright) and others.
  The probes for SSRF, path traversal, NoSQL operators and race conditions normally find nothing.
- **Deep throttle** (`--deep-throttle`): 10 to 500 wrong logins with 5 to 60
  seconds between them, to find when your site locks an address. It uses one
  made-up user and one fixed wrong password. The rest of the scan sends up to 16
  wrong logins to the login page before it (27 with `--aggressive`), and more by
  XML-RPC, so an early lock shows as attempt 1 or is missed. A login page that mentions
  reCAPTCHA or Cloudflare counts as locked at attempt 1. A lock that drops the connection is always missed: the
  report then says that there is no throttling.
- **Authenticated** (`--auth-user`, `--auth-pass`): logs in and opens
  wp-admin pages. It reports if new users become administrators by default and,
  with wp-admin in English, lists the administrators if there is more than one, but on
  WordPress 6.8 no plugins, updates or Site Health items. An
  application password reads the list of users instead ([details](docs/auth.md)).

All checks but one have an OWASP Top 10 and a MITRE ATT&CK tag, and 189 have CWE
and D3FEND tags. Compliance references exist for 12 frameworks: PCI-DSS 4.0 for
278 of the 295 checks, NIST 800-53 and ISO 27001 for 292; HITRUST CSF, CMMC 2.0,
NIST CSF 2.0, CIS v8 and ISO 27001:2022 Annex A for 160; HIPAA, SOC 2, FedRAMP
and GDPR for 45. ISO 27001 is counted twice, because the data holds two mappings
for it.

---

## Report files

| Flag | File | Content |
|------|------|---------|
| (default) | `wpsecscan-<host>-<ts>.html` | Report for the browser, with copy and print buttons. Click "Expand all" first: closed sections are not printed |
| (default) | `wpsecscan-<host>-<ts>.json` | All findings with confidence and tags |
| `--csv` | `wpsecscan-<host>-<ts>.csv` | Spreadsheet; cells are escaped against formula injection |
| `--sarif` | `wpsecscan-<host>-<ts>.sarif` | SARIF 2.1.0. GitHub code scanning rejects it, because each location is a web address and not a file of the repository |
| `--md` | `wpsecscan-<host>-<ts>.md` | Markdown |
| `--xlsx` | `wpsecscan-<host>-<ts>.xlsx` | Excel workbook with a sheet per OWASP category. It fails when a finding quotes a binary file, such as an exposed `backup.zip` |
| `--burp-export` | `wpsecscan-<host>-<ts>-burp-scope.xml` | The scanned host and the hosts that findings link to, as a list in XML. Burp cannot load it, and it can hold sites of other companies |
| `--exec-pdf` | `wpsecscan-<host>-<ts>-exec.pdf` | One-page summary; an HTML file without `reportlab` |
| `--har FILE` | `FILE` | Requests of the main HTTP client, without cookies and authorization headers. `--replay-har` sends the requests of such a file again, writes included, but without some of the query strings and with different bodies |

`--format` takes json, html, csv, md, xlsx, sarif, burp, docx and exec-pdf.

## Work with a saved report

```powershell
# Convert it to one of 14 emit formats (`wpsecscan emit --help` lists them)
wpsecscan emit cef report.json --out events.cef
wpsecscan emit spdx-sbom report.json --out sbom.json   # SPDX-style JSON; validators may reject it

# Send it, or write a file for another tool. Most need environment variables first:
# `wpsecscan push --help` lists them, except for sentry, datadog and defectdojo
wpsecscan push defectdojo report.json
wpsecscan push chat report.json          # Mattermost, Rocket.Chat or Telegram
wpsecscan push gitlab-ci report.json     # a JSON file with the high and critical findings

# Compare two reports
wpsecscan --diff old.json new.json

# Rule-based helpers; none of them calls a language model
wpsecscan ai injection-check response.txt
wpsecscan ai control-map report.json --framework pci     # or iso27001
```

`--push-jira`, `--push-linear`, `--push-servicenow`, `--push-github`,
`--push-redmine`, `--push-bugzilla` and `--push-trac` file findings during a scan. A finding
filed in one of them is not filed in a second one (ServiceNow excepted). Bugzilla 5.0
and 5.2 do not read the API key in the place where the scanner puts it, so nothing is
filed there.

Language models are optional. `--ai-explain-for`, `ai-triage` and `ai-agent` use your
own OpenAI or Anthropic key or your own Ollama server, and send it findings of your
site. Each `ai-triage` command is off until you switch it on with `wpsecscan ai-options set`.
With an OpenAI key and no Anthropic key they use `gpt-4o-mini`, which OpenAI shuts down on 14 January 2027.
Unset the keys and the Ollama address to switch everything off; see [docs/ai.md](docs/ai.md).

## Scan again and again

```powershell
wpsecscan sites add https://your-wp-site.com --weekly   # read the note on .wpsecscan.toml below
wpsecscan schedule install               # Mondays 03:00: scan; daily 02:00: refresh the CVE list
wpsecscan compare https://your-wp-site.com   # difference between the last two scans
wpsecscan kev https://your-wp-site.com       # scan, then show only CVEs known to be exploited
wpsecscan --daemon config.json           # own schedule, times in UTC; YAML needs the [yaml] extra
```

`kev` needs a pip install. With the Windows `.exe` it does not scan; it can only show
matches from an older saved scan.

`schedule install` uses Task Scheduler, launchd or systemd. In v2.9.1 it works with a
pip install (on Linux and macOS only if `wpsecscan` is on your PATH), not with the `.exe`, and the weekly scan leaves no report on Windows (on macOS probably none either, not tried): see
[docs/weekly-scans.md](docs/weekly-scans.md#schedule).

`sites scan`, the weekly job and `portfolio` start scans without `--quiet`, so on a normal
WordPress site they write no report (see [First scan](#first-scan)). `sites scan` and
`portfolio` need a pip install; with the Windows `.exe` they scan nothing. Put a file named
`.wpsecscan.toml` with the line `no_console = true` in the folder they start in (for the
Linux job your home folder). The Linux job runs only while you are logged in, unless you
run `loginctl enable-linger` once.

`--api-server HOST:PORT` offers scans over HTTP. It needs a token of 16
characters or more (`WPSECSCAN_API_TOKEN` or `--api-token`) and takes a list of allowed hosts, `WPSECSCAN_API_ALLOWED_TARGETS`. In v2.9.1 that list is no barrier: whoever has the token can get around it;
see [docs/api-reference.md](docs/api-reference.md). `--daemon` and `--api-server` ignore the other
scan options of the command line, `--proxy` among them.

`wp-plugin/wpsecscan-companion/` holds the source of a WordPress plugin that lets the
scanner read data from inside your site with a short-lived token (set its limit to 60 uses or
more; WordPress in a subfolder is not supported). It is not a release
asset; see [docs/wp-plugin.md](docs/wp-plugin.md).

---

## Graphical interface

- **Profiles**: File → *Save current settings as profile...*; load them from File → Profiles.
- **Recent sites**: the URL field remembers the last 20.
- **Several sites**: Tools → Multi-target scans a list and shows one row per site with
  the score and the change since the last scan. Write each address with `https://`;
  without it the change is measured against another site. Two installs under one host name
  share one history.
- **Schedule** (packaged `.exe` only): Tools → Schedule registers a daily, weekly or
  monthly task. Pick an output folder inside your user folder.
- **Compare**: Tools → Snapshot diff compares two saved JSON reports.
- **Risk trend**: a small text chart of past scores.
- **Annotations**: right-click a finding to mark it as accepted risk or false positive (on
  Windows and Linux; on a Mac the menu may not open, not tried).
  Do this with "Group by OWASP" off; a mark set in that view is lost.
- **Filters**: only new, only confirmed, by severity, and hide annotated (with "Group by
  OWASP" off). In v2.9.1 rows that a filter or the search has hidden do not come back when you
  undo it, and `info` findings are hidden from the start: switch "Group by OWASP" on to see
  them all.
- **Export and push**: File → Export As and File → Push to.
- **Cancel**: a cancelled scan keeps the results it has.

---

## Options you will use most

`wpsecscan --help` lists the options of a scan and the 66 subcommands.

```
wpsecscan [URL] [options]

  --file FILE                  List of addresses, one per line
  --out PATH                   Output folder, or a file name with an extension
                               (with --file give a folder)
                               (default: current folder)
  --json-only / --html-only    Only one of the two default reports
  --quiet, -q                  No findings in the terminal; reports are still written
                               (needed in v2.9.1, see First scan)
  --no-live                    No live dashboard (for logs and pipes)

  --aggressive                 Add the aggressive checks; needs ownership consent
  --owned                      I own this target or may test it
  --prove                      Extra requests for findings of sqli and ssrf (a hint, not proof)
                               Needs --aggressive.
  --deep-throttle              Map the login lock-out
  --auth-user / --auth-pass    Login for the authenticated check
  --companion-token TOKEN      Token of the companion plugin

  --timeout SECONDS            Per request (default 15)
  --concurrency N              Requests at the same time per host (default 10)
  --site-concurrency N         Sites at the same time with --file (default 1)
  --insecure                   Do not verify TLS certificates (the login still does)
  --update-db                  Refresh the CVE list (exit code 75: all sources failed)
  --diff-against BASELINE.json Show what is new or resolved since a saved report
                               (prints nothing with --json-only, --format json or --tldr)
  --debug                      Log to ~/.wpsecscan/logs/
  --completion SHELL           Completion script for bash, zsh, powershell or fish
```

`wpsecscan check disable <id>` skips a check in all later scans, and
`wpsecscan check enable <id>` brings it back.

## Files

Settings and history are kept in `~/.wpsecscan/`. Command-line reports go to the current
folder or `--out`. Without `--out`, `portfolio` uses `wpsecscan-portfolio` and `worker` uses
`wpsec-worker-out`. `sites scan` uses `wpsecscan-reports`, and `--demo` uses
`~/.wpsecscan/demo/`.

| Path | Content |
|------|---------|
| `sites.json` | Your site list |
| `reports/` | A copy of each scan (not of `--daemon` and `--api-server`), for `compare` and the trend |
| `vuln-db.json` | The CVE list after `--update-db` |
| `disabled_checks.json` | Checks you switched off |
| `annotations.json`, `comments.json` | Your notes on findings |
| `profiles.json`, `settings.json` | GUI profiles and saved tokens |
| `logs/` | `--debug` logs and crash reports |

`WPSECSCAN_HOME` moves most of them; logs and a few GUI screens stay in `~/.wpsecscan/`.

For a command-line scan, tokens and passwords can come from the environment:
`WPSECSCAN_AUTH_PASS`, `WPSECSCAN_AUTH_APP_PASSWORD`, `WPSECSCAN_COMPANION_TOKEN`,
`WPSECSCAN_PROXY_AUTH`, `WPSECSCAN_WPSCAN_TOKEN`, `WPSECSCAN_HIBP_TOKEN`,
`WPSECSCAN_ABUSEIPDB_TOKEN`, `WPSECSCAN_GITHUB_SEARCH_TOKEN`. `wpsecscan only`, `refix`
and `sites add` do not read them.

---

## Safety

- **Use it only on sites you own** or have written permission to test.
- `--aggressive` runs only the default scan unless you confirm ownership: `--owned`,
  `WPSECSCAN_OWNED_TARGETS`, `wpsecscan owned add <host>`, `owned` in a config file, or
  YES at the prompt or in the GUI. It is also left out when the response headers show
  Cloudflare or Sucuri, or a `Server` header names Akamai, unless `WPSECSCAN_OVERRIDE_WAF_DERATE=1` is set. It is
  not left out for Wordfence, which adds no such header. Behind another firewall or CDN that the scan detects (a plain LiteSpeed or
  OpenResty web server counts as one), up to 11 of the 31 aggressive checks are skipped
  after three in a row that find nothing. `wpsecscan only` with
  `--aggressive` looks for no firewall: with the consent, it runs the check behind
  Cloudflare too. `wpsecscan refix` cannot run most aggressive checks and still says `PASS`.
- The consent is for the site you scan, but `websocket_fuzz` (only with the Python package
  `websockets` installed) and `ssti` (only with an unusual kind of link on the home page) can also
  send attack strings to hosts of other companies: see the
  [known limits](https://wpsecscan.com/docs/#known-limits). `wpsecscan check disable websocket_fuzz`
  and `wpsecscan check disable ssti` stop them.
- There is no password brute force. `--aggressive` tries up to 10 well-known default
  logins.
- Do not type a password on the command line: a crash report in `~/.wpsecscan/logs/`
  holds the full command. For a scan, use the environment variable or `--auth-pass -`;
  `wpsecscan only` and `sites add` know neither.
- A scan opens no listening port. `mobile-api`, `slack-app`, `--api-server` and the
  mobile companion of the GUI do, when you start them; all but `--api-server` listen on
  all network interfaces.
- `--proxy` covers the main HTTP client only. Some checks connect directly, so it does
  not hide your address.
- A default scan asks outside services about your site: the
  [docs page](https://wpsecscan.com/docs/#default-scan) and the
  [privacy page](https://wpsecscan.com/privacy/) name many of them. Usage analytics are off, and v2.9.1 records no events when you switch them on.

## Troubleshooting

**Windows Defender flags `wpsecscan.exe`.** The program contains file names of known web
shells (such as `c99.php`) that it looks for on your site. Check the download first
([docs/verify-release.md](docs/verify-release.md)). Then type in an administrator
PowerShell:

```powershell
Add-MpPreference -ExclusionPath 'C:\path\to\the\folder'
```

In the GUI of the Windows `.exe`, Tools → *Add Windows Defender exclusion...* does the same for
the folder of the program. Its button *Add exclusion now* also excludes the two programs as
processes, and fails when the path has a space in it: use *Copy command* then.

**"DB: not loaded"** in the GUI: click *Refresh vuln DB*, or run `wpsecscan --update-db`.

**A slow site gives few findings**: allow more time per request with `--timeout 60`.

**Remove a scheduled task**: `wpsecscan schedule uninstall`. Tasks made in the GUI are
listed by `schtasks /Query | findstr WPSecScan` and removed with
`schtasks /Delete /TN <name> /F`.

**The GUI does not start**: check that Tk is installed (Linux, Homebrew: see
[Graphical interface](#graphical-interface)) and that `~/.wpsecscan` is writable. To see the error, run
`python run_gui.py` from a source checkout.

More in [docs/troubleshooting.md](docs/troubleshooting.md).

---

## License & disclaimer

Licensed under **AGPLv3+** (from v1.9.0 onward; v1.0.0 to v1.8.0 were MIT).
See [LICENSE](LICENSE) and [NOTICE](NOTICE).

**AGPL network clause**: if you run a modified WPSecScan as a hosted service
(SaaS, web UI, paid scanning tier), you must offer your modified source
to the users of that service under the same AGPLv3+ terms. Private internal use and
modifications stay private. For commercial-distribution licensing terms outside AGPLv3,
email contact@wpsecscan.com.

This tool is for **defensive use** on sites you own. Use against third-party
sites without explicit written permission is illegal in most jurisdictions
under the Computer Fraud and Abuse Act (US) / Computer Misuse Act (UK) /
equivalent laws elsewhere.

The authors take no responsibility for misuse.
