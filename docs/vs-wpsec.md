# WPSecScan vs WPSec.com

This page lists what WPSecScan does. It does not say what wpsec.com offers or
lacks; for that, see [wpsec.com](https://wpsec.com/).

You install WPSecScan and run it yourself. It has a command line and a desktop
GUI, not a web UI.

| Dimension | **WPSecScan (this project)** |
|-----------|------------------------------|
| **Pricing** | Free, AGPLv3, unlimited sites |
| **Deployment** | Runs on your machine. It does send lookups about the target to third-party services |
| **Source code** | Open (audit + fork) |
| **Scan count** | 294 checks. Some do nothing or less than their name says |
| **Compliance** | Check-level mappings for 12 frameworks (PCI 4.0, NIST 800-53, ISO 27001, HIPAA, SOC 2, FedRAMP, GDPR, HITRUST, CMMC, NIST CSF 2.0, CIS v8, ISO 27001:2022; ISO 27001 is counted twice); OWASP and ATT&CK tags on all checks but one |
| **AI augmentation** | Optional, your own key (OpenAI, Anthropic or Ollama), with secret masking, off by default. The AI remediation helper does not work in v2.9.1 |
| **Authenticated scan** | Password or Application Password (finds little today, see [auth](auth.md)); companion-plugin token |
| **Multi-site list** | Yes (`wpsecscan sites`; the GUI shows a read-only summary box) |
| **Scheduling** | `schedule install` sets a weekly scan in Windows Task Scheduler, launchd or systemd (pip install). In v2.9.1 it leaves no report on Windows, probably none on macOS (not tried), and on Linux only with a [small file](weekly-scans.md#schedule) in your home folder and while you are logged in (or after `loginctl enable-linger` once) |
| **Email alerts** | No |
| **Slack** | A webhook field in the GUI sends a message in Slack's form. Teams addresses are refused |
| **Jira / Linear / GitHub Issues filing** | Yes |
| **CI/CD integration** | Yes: `--fail-on` exit codes plus templates in `ci/` that need [corrections](ci.md#exit-codes) first |
| **Aggressive payload checks** | Yes (`--aggressive`: SQLi, XSS, SSRF, path traversal), with ownership consent. By default they are dropped when the response headers show Cloudflare or Sucuri, or a `Server` header names Akamai |
| **WP companion plugin** | Yes, token-gated. With the default token setting most of its data is missing: see [wp-plugin.md](wp-plugin.md) |
| **PCI evidence pack** | A short JSON note with the detected payment plugins and five PCI DSS control numbers. It holds no test results |
| **Headless DOM-XSS** | Yes (Playwright opt-in, with `--aggressive`) |
| **YAML / nuclei templates** | Your own YAML templates, in a subset of the nuclei format, in `~/.wpsecscan/templates/`. Needs the `yaml` extra |
| **Own checks** | Drop a Python file into `~/.wpsecscan/plugins/`. It runs with your full permissions |
| **Offline mode / air-gapped** | No. `WPSECSCAN_NO_NETWORK=1` stops some lookups only |

A default scan is not passive: besides page requests it sends wrong logins,
attack test strings such as a script tag, false host names to your home page,
POST requests such as fake payment notices, and write methods such as PUT and
DELETE. It also asks for about 100 files that should be secret, such as `.env`
and database backups, tries to connect to 24 service ports of the server, such
as SSH, databases and Redis, and asks outside services about your site.

What does not work in v2.9.1 is listed under
[known limits](https://wpsecscan.com/docs/#known-limits).

## Try it

Homebrew, Debian (from 12) and Ubuntu (from 23.04) refuse `pip install` outside a virtual
environment. There, install [pipx](https://pipx.pypa.io/) first and use
`pipx install wpsecscan`.

```bash
pip install wpsecscan
wpsecscan sites add https://your-site.com --weekly
wpsecscan schedule install --time 03:00
```

These commands add your site to the list and schedule a weekly scan of it.
In v2.9.1 the weekly scan leaves no report on Windows, and probably none on macOS (not tried). On Linux it
needs a file `.wpsecscan.toml` with the line `no_console = true` in your home folder, and it runs only while you
are logged in, unless you run `loginctl enable-linger` once. There is no email report, and scans do send lookups to third parties. See
[weekly-scans.md](weekly-scans.md).
