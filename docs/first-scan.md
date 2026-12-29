# Your first scan

## Before you scan

Scan only sites you own or have written permission to test.

A default scan is not passive: besides page requests it sends wrong logins,
attack test strings such as a script tag, false host names to your home page,
POST requests such as fake payment notices, and write methods such as PUT and
DELETE. It also asks for about 100 files that should be secret, such as `.env`
and database backups, tries to connect to 24 service ports of the server, such
as SSH, databases and Redis, and asks outside services about your site. See the
[known limits](https://wpsecscan.com/docs/#known-limits).

Give the final address of your site. The scanner does not follow redirects: if
`example.com` sends visitors to `www.example.com`, scan the `www` address. Otherwise
most checks read only an empty redirect and find nothing, and some report critical
or high findings that are not real.

Two default checks need care:

- `subdomains` takes the last two parts of the host name as the domain. For an
  address such as `shop.example.co.uk` it looks up `co.uk` and requests other
  people's hosts. Switch it off first: `wpsecscan check disable subdomains`.
- `openapi_scanner`: if the site publishes an OpenAPI file, a scan calls up to
  50 of the listed routes with the listed method, DELETE included. A route that is
  written as a full address on another host is called there. `{id}` and
  four other placeholders are filled in with `1`.
  `wpsecscan check disable openapi_scanner` avoids it.

## CLI

```
wpsecscan https://example.com --quiet
```

JSON + HTML reports are written to the current directory. `--out` changes that. It takes
a folder, or a file name with an extension, inside the current folder or your user
folder, unless `WPSECSCAN_ALLOW_ANY_OUT=1` is set.

Do not leave out `--quiet` in v2.9.1. Without it the scan of a normal WordPress
site stops with `FATAL: closing tag '[/wp-login.php]' ...` and writes no report:
WordPress sets its login cookie without a SameSite flag, and the terminal output
cannot show the text of that finding. With `--quiet` the terminal shows no
findings; read the reports. The GUI is not affected.

### Common flags

| Flag | Effect |
|------|--------|
| `--aggressive` | Run aggressive (active payload) checks. **Only on sites you own**: these send actual SQLi / XSS / SSRF probes. Without recorded ownership the scan runs without them (`--owned`, `WPSECSCAN_OWNED_TARGETS`, `wpsecscan owned add <host>`, or YES at the prompt or in the GUI). They are also dropped when the response headers show Cloudflare or Sucuri, or a `Server` header names Akamai (unless `WPSECSCAN_OVERRIDE_WAF_DERATE=1` is set). Behind another firewall or CDN that the scan detects (a plain LiteSpeed or OpenResty web server counts as one), up to 11 of the 31 aggressive checks are skipped after three in a row that find nothing. |
| `wpsecscan only <check_id> <url>` | Run a single check. See [checks/](checks/) for IDs. `core_cves`, `plugin_cves` and `theme_cves` find no known vulnerabilities by version this way. |
| `wpsecscan check disable <id>` | Skip a check on future scans (`check enable <id>` undoes it). |
| `--demo` | Show a sample report made of made-up findings; nothing is scanned. |
| `--out DIR` | Write the reports to a directory, or give a file name with an extension. |
| `--json-only` | Write only the JSON report (`--html-only` for only HTML). |
| `--file urls.txt` | Scan a batch of URLs (one per line, each with `https://`). |
| `--auth-user X --auth-pass -` | Authenticated scan; asks for the password (see [auth](auth.md)). |

## GUI

Double-click `wpsecscan-gui.exe`.

- Paste the URL into the top bar → click **Scan**.
- Watch the live activity log in the right pane.
- Findings populate the table — click any row for full evidence + remediation.
- The GUI calls no language model: the AI items in its right-click menu answer
  "skipped" (see [ai.md](ai.md)).

## What to do with results

- HTML report has severity filters, fix advice on findings and copyable snippets for some checks.
  In v2.9.1 the `medium` filter button does nothing, and `info` hides medium findings too. Click "Expand all" before you search
- JSON report is `report.schema.json`-compliant for tooling integration
- Use `--diff old.json new.json` (or Tools → Snapshot diff in the GUI) to see what changed
- The Star button keeps a copy of the current scan. To record a reviewed finding, annotate it as accepted risk or false positive
