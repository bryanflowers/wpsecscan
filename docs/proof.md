# Proof helpers (`--prove`)

`--prove` (`-P`) adds the result of a follow-up request to the finding in the
report. Read it as a hint, not as proof. There are five helpers, defined in the `PROVERS` table in
`wpsecscan/prove.py`. In v2.9.1 only two of them, `sqli` and `ssrf`, send a new
request. The ones for `path_traversal` and `xss_reflected` are answered from the
scan's own cache, so they prove nothing new, although the report says
"deterministic". The fifth, for open redirects, does nothing.

| Check id | What it does | Evidence kept |
|---|---|---|
| `sqli` | Asks for the database version, nothing else. For a time-based finding it compares with no normal request, so a page that is merely slow is reported as `mysql_version_family=8.x`. | The database version, or only its major number (8 or 5) for time-based and boolean cases. No tables, schema or user data. |
| `path_traversal` | Nothing new in v2.9.1: the answer comes from the scan's own cache. It does not move on to other files. | A short, partly masked preview (200 characters at most) of the answer already seen. |
| `ssrf` | Sends a loopback address to the parameter and records the status and first 100 characters; it does not prove the fetch happened: any HTML page, an error page too, is reported as "Internal localhost reachable". Loopback only: no cloud-metadata or private-range targets. | HTTP status and a 100-character body preview. |
| `xss_reflected` | Nothing new in v2.9.1: the answer comes from the scan's own cache. Nothing is submitted. | A yes/no flag and the marker. |

## Read-only

- Every SQL string is a module-level constant, never built from input.
  `_assert_select_only` rejects multi-statement SQL, anything over 600 bytes,
  and a list of write, schema, file and transaction keywords. It runs on every
  constant when the module is imported.
- The SQL injection helper sends one or two GET requests and the SSRF helper one.
- Only the path-traversal preview is masked, and only for `wp-config` secrets,
  long hex strings and `sk-` keys. Check both previews before sharing a report.
- Anything beyond this (table dumps, hash extraction, file writes, code
  execution) is out of scope. Use a dedicated tool for that, on a target you
  are authorised to test.

## Requirements

- `--prove` requires `--aggressive`. Without a confirmed aggressive finding
  there is nothing to prove.
- `--prove` is single-target. It refuses `--file` batch mode with exit code 64.
- Aggressive mode needs ownership consent for the target host: `--owned`, the
  `WPSECSCAN_OWNED_TARGETS` environment variable, `wpsecscan owned add <host>`,
  `owned = true` in a config file (a `.wpsecscan.toml` in the current folder is
  loaded without asking), or typing YES when asked on a terminal.
  With no consent recorded, the aggressive checks and `--prove` are switched
  off and the rest of the default scan runs. Consent logic lives in
  `wpsecscan/consent.py`.
- With consent, the aggressive checks are still dropped when the response headers show
  Cloudflare or Sucuri, or a `Server` header names Akamai; then there is nothing to
  prove either. `WPSECSCAN_OVERRIDE_WAF_DERATE=1` turns that off. The report does not
  say that it happened.

A default scan is not passive: besides page requests it sends wrong logins,
attack test strings such as a script tag, false host names to your home page,
POST requests such as fake payment notices, and write methods such as PUT and
DELETE. It also asks for about 100 files that should be secret, such as `.env`
and database backups, tries to connect to 24 service ports of the server, such
as SSH, databases and Redis, and asks outside services about your site. Full
list of limits: <https://wpsecscan.com/docs/#known-limits>

## Where the evidence goes

Evidence is included in the HTML and JSON report. No separate proof file is
written, even though `--help` mentions one.
