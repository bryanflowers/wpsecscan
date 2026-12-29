# Troubleshooting common scan errors

For network errors a scan normally prints no error name. The failed requests
get no answer, and checks find little or nothing. What does not work in
v2.9.1 is listed under [known limits](https://wpsecscan.com/docs/#known-limits).

## FATAL: closing tag '[/wp-login.php]' ...

**Symptom**: a scan from the command line stops with this line, exit code 1, and
writes no report.

**Fixes**:
- Add `--quiet`. This is needed on a normal WordPress site in v2.9.1: WordPress
  sets its login cookie without a SameSite flag, and the terminal output cannot
  show the text of that finding.
- For commands that start scans themselves, such as `sites scan` and `portfolio`
  (pip install only; with the Windows `.exe` they scan nothing), put a file named `.wpsecscan.toml` with the line `no_console = true` in the
  folder you start them from.

## TLS verification failed

**Symptom**: checks find little or nothing on an `https://` site.

**Fixes**:
- The target's certificate is invalid or expired. Verify with
  `openssl s_client -connect host:443`, or open the site in a browser (Windows has no
  `openssl` of its own).
- For known self-signed test sites only: `wpsecscan <url> --quiet --insecure`.
  The login of an authenticated scan still verifies the certificate.
  Do not use `--insecure` against production targets.

## DNS lookup failed

**Symptom**: checks find little or nothing, and the host name may not resolve.

**Fixes**:
- Confirm the host is reachable from your machine: `nslookup <host>`.
- Behind a corporate proxy? Set the env var `HTTPS_PROXY` (`HTTP_PROXY` counts for `http://` sites only)
  OR pass `--proxy http://your.proxy:8080`.
- To try another DNS resolver, change the DNS server in your operating system.

## HTTP 403 Forbidden on every probe

**Symptom**: WAF detected; finding evidence shows blocked responses.

**Fixes**:
- Allow-list your scanner IP in the WAF (Cloudflare / Wordfence /
  Sucuri / WP Cerber). Authorized scanning requires it.
- For Cloudflare, set `--user-agent "Mozilla/5.0 (compatible; ...)"`
  to a less obvious one. Most requests identify themselves as
  WPSecScan by default. A few checks send the HTTP library's own name
  (`python-httpx`), which `--user-agent` does not change, and logged-in requests
  use a Chrome User-Agent.

## HTTP 429 Too Many Requests

**Symptom**: rate-limit exhaustion; most checks return empty.

**Fixes**:
- Lower concurrency: `--concurrency 2`.
- `--timeout` does not pace the scan. It only sets how long a request of the main
  HTTP client may take; some checks use fixed limits.
- If the site has its own rate-limit (rate-limit-by-IP), your scan
  shares the bucket with legitimate users. Schedule scans for
  off-peak windows.

## Connection refused / connection reset

**Symptom**: TCP-level failure mid-scan.

**Fixes**:
- Target may be temporarily down. Verify with `curl -I <url>`
  (in PowerShell `curl.exe -I <url>`).
- Aggressive checks can trip an IDS/IPS into dropping traffic. Run the
  default scan first: `wpsecscan <url> --quiet` (no `--aggressive`).
  A default scan is not passive: besides page requests it sends wrong logins,
  attack test strings such as a script tag, false host names to your home page,
  POST requests such as fake payment notices, and write methods such as PUT and
  DELETE. It also asks for about 100 files that should be secret, such as
  `.env` and database backups, tries to connect to 24 service ports of the
  server, such as SSH, databases and Redis, and asks outside services about
  your site.
- Cloudflare's "I'm under attack" mode answers with a challenge page instead of
  your site: pause it for the duration of the scan window.

## Read timeout

**Symptom**: checks find little or nothing on a slow site.

**Fixes**:
- Increase `--timeout 60` (default is 15 seconds).
- The target is slow under load. Combine with `--concurrency 1` to
  serialize requests so the server has time to respond.

## Proxy auth failed

**Symptom**: the proxy asks for a login (`407 Proxy Authentication Required`).

**Fixes**:
- Pass `--proxy-auth user:pass` alongside `--proxy <url>`. The address must start with
  `http://`, `https://` or `socks5://`; without it v2.9.1 drops the proxy without a message.
- NTLM proxies are not supported.

## v2.8.1 CI progress dots not appearing

**Symptom**: piped output is silent during scan.

**Fix**: this was a regression in v2.8.1 (`_ci_on_progress` parameter
order was reversed). Upgrade to v2.8.2.

## Open an issue

For anything not covered: <https://github.com/bryanflowers/wpsecscan/issues>
