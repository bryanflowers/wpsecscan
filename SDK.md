# WPSecScan — Embeddable SDK

WPSecScan is importable as a Python library. Use it to embed scanning into
your own tools, CI pipelines, or custom dashboards.

## Install

```bash
pip install wpsecscan
```

Where pip is refused (Homebrew, Debian from 12, Ubuntu from 23.04), make a virtual
environment first. A pipx install does not make the package importable in your own code.

To work from a source checkout instead:

```bash
git clone https://github.com/bryanflowers/wpsecscan.git
pip install -e ./wpsecscan
```

## 30-second example

```python
import asyncio
from wpsecscan.scanner import scan
from wpsecscan.reporters import json_out, html as html_reporter

async def main():
    report = await scan(
        "https://your-wp-site.com",
        aggressive=False,           # default scan (see below)
        timeout=15.0,
        concurrency=10,
    )
    print(f"Risk score: {report.risk_score}/100")
    for r in report.results:
        for f in r.findings:
            if f.severity in ("critical", "high"):
                print(f"  [{f.severity.upper()}] {f.title}")

    # Save reports
    from pathlib import Path
    Path("report.html").write_text(html_reporter.render(report), encoding="utf-8")
    Path("report.json").write_text(json_out.render(report), encoding="utf-8")

asyncio.run(main())
```

A default scan is not passive: besides page requests it sends wrong logins,
attack test strings such as a script tag, false host names to your home page,
POST requests such as fake payment notices, and write methods such as PUT and
DELETE. It also asks for about 100 files that should be secret, such as `.env`
and database backups, tries to connect to 24 service ports of the server, such
as SSH, databases and Redis, and asks outside services about your site. Scan
only sites you own or are authorised to test. The limits of this release are
listed at <https://wpsecscan.com/docs/#known-limits>.

## Public API surface

### Top-level

```python
from wpsecscan.scanner import scan
# scan(target, *, timeout=15.0, user_agent=DEFAULT_USER_AGENT, concurrency=10,
#      verify_tls=True, wpscan_token=None, aggressive=False, prove=False,
#      sequential=True, auth_user=None, auth_pass=None,
#      auth_app_password=None, auth_totp=None, companion_token=None,
#      proxy=None, proxy_auth=None, hibp_token=None, deep_throttle=False,
#      deep_throttle_attempts=None, deep_throttle_pacing_s=None, har=False,
#      har_path=None, parallel_groups=False, checkpoint=False,
#      abuseipdb_token=None, vt_token=None, github_search_token=None,
#      patchstack_token=None, since=None, on_progress=None,
#      is_cancelled=None, is_paused=None, consent=None) -> ScanReport
```

`aggressive=True` needs `consent=True` or a recorded ownership entry.

### Models

```python
from wpsecscan.models import ScanReport, CheckResult, Finding, SEVERITIES
# Finding(severity, title, evidence="", remediation="", url="", extra={})
# CheckResult(check_id, check_name, findings=[], error=None, duration_ms=0)
# ScanReport(target, scanned_at, duration_ms, results=[])
#   .summary -> {sev: count}
#   .risk_score -> int 0-100
#   .all_findings -> [Finding, ...]
```

### Reporters

```python
from wpsecscan.reporters import (
    console as console_reporter,   # rich-formatted terminal output (see below)
    html as html_reporter,         # HTML with risk banner + exploit playbooks
    json_out as json_reporter,     # JSON with KEV/EPSS, OWASP/ATT&CK tags, PCI/NIST/ISO mappings
    markdown as md_reporter,       # GitHub-flavored markdown
    csv_out as csv_reporter,       # formula-injection-safe CSV
    sarif as sarif_reporter,       # SARIF 2.1.0 (GitHub code scanning rejects it)
    xlsx_out as xlsx_reporter,     # XLSX with per-OWASP-category sheets
)
# html, json_out, markdown, csv_out, sarif and xlsx_out have:
#   render(report) -> str (xlsx_out: bytes)
#   write(report, path) -> None
# console has only render(report, console=None), which prints and returns None.
# In v2.9.1 it stops with a MarkupError on the report of a normal WordPress site;
# use one of the others.
```

### Integrations

```python
from wpsecscan.integrations import (
    cisa_kev,        # cisa_kev.is_kev("CVE-2024-1234") -> bool
    epss,            # epss.lookup_scores(["CVE-2024-1234"]) -> {cve: {epss, percentile, date}}
    github_issues,   # github_issues.create_issues_for_report(report, repo, token)
)
```

### Custom checks (drop-in plugins)

Create `~/.wpsecscan/plugins/my_check.py`:

```python
from wpsecscan.models import Finding

CHECK_ID = "my_company_specific_check"
CHECK_NAME = "MyCompany custom check"
IS_AGGRESSIVE = False

async def check(client, ctx):
    r = await client.get("/our-internal-endpoint")
    if r is None:
        return []
    if r.status_code == 200 and "DEBUG_MODE" in (r.text or ""):
        return [Finding(
            severity="high",
            title="Internal debug endpoint exposed",
            evidence=f"GET /our-internal-endpoint -> {r.status_code}",
            remediation="Disable internal debug mode in production.",
            url=ctx["target"],
        )]
    return []
```

The check is loaded the next time the program starts.

### Custom signatures / payloads

Drop JSON files in `~/.wpsecscan/signatures/` or `~/.wpsecscan/payloads/`.
Signatures are used in aggressive scans; payloads appear in the GUI payload
tester only.

Schema matches `wpsecscan/data/exploit_signatures.json` and `wpsecscan/data/payloads.json`.
Every payload must declare `"read_only": true` or loading fails.

### Progress callbacks

```python
import asyncio
from wpsecscan.scanner import scan

def on_progress(event, check_id, check_name, result):
    # event in {"start", "step", "done"}
    print(f"{event}: {check_id} - {check_name}")

asyncio.run(scan("https://your-wp-site.com", on_progress=on_progress))
```

### Cancellation

```python
import asyncio
import threading
from wpsecscan.scanner import scan

cancel_flag = threading.Event()
report = asyncio.run(scan("https://your-wp-site.com", is_cancelled=cancel_flag.is_set))
# The scanner checks is_cancelled() between checks; the deep throttle check also polls it.
```

## Stability

The library API may change in any release; see [CHANGELOG.md](CHANGELOG.md).

## Daemon mode

The `--daemon` config file is described in
[DISTRIBUTED-SCAN.md](DISTRIBUTED-SCAN.md).
