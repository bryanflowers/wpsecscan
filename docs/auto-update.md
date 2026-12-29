# Auto-updating WPSecScan

Two things get updated: the program and the vulnerability database.

| Layer | What it is | Default cadence | How to change |
|-------|------------|-----------------|---------------|
| **Scanner binary** | `wpsecscan.exe` / `wpsecscan-gui.exe` | The command line checks when a scan starts, the GUI when it opens; the answer is reused for a day; manual download | `--no-update-check` turns it off on the command line; the GUI has no switch |
| **CVE database** | Vulnerability data from the project's nightly feed (NVD, Mitre, GitHub advisories, OSV) → `~/.wpsecscan/vuln-db.json` | Daily refresh once scheduled | `wpsecscan schedule install` (pip install) registers it |

Exploit signatures ship with the program. `wpsecscan db signatures` downloads a
copy that no check reads.

## Quick start

```bash
# Once, after install
wpsecscan sites add https://yoursite.com --weekly
wpsecscan schedule install --time 03:00      # Mon 03:00 scan + daily 02:00 DB refresh
```

From this point on:

- **Daily at 02:00** local time the vulnerability database is downloaded from the
  nightly feed. It replaces the built-in list, and today the feed lacks 23 of the 26
  plugins on that list (see [known limits](known-limits.json)).
- **Mondays at 03:00** local time the sites added with `--weekly` are scanned
  (pip install). In v2.9.1 this scan leaves no report on Windows, and probably none
  on macOS (not tried). On Linux it needs a file `.wpsecscan.toml` with the line
  `no_console = true` in your home folder. See [weekly scans](weekly-scans.md#schedule).
- On Linux both timers run only while you are logged in, unless you run
  `loginctl enable-linger` once.

## Manual commands

### Check status

```bash
wpsecscan db status
```

Output:
```
  source:        cache
  cache path:    /home/you/.wpsecscan/vuln-db.json
  cache exists:  True
  entries:       730
  age:           1 days
  stale:         False  (threshold 7 days)
```

### Force refresh

```bash
wpsecscan db update       # downloads the nightly feed, which replaces the built-in list
wpsecscan db signatures   # exploit_signatures.json from GitHub raw (no check reads this copy)
```

### CVE alerts

In v2.9.1 `wpsecscan db subscribe WEBHOOK_URL` saves a webhook and
`wpsecscan db alert-check` runs, but no alert is sent.
`wpsecscan db unsubscribe WEBHOOK_URL` removes a saved webhook.

## API keys

No key is needed. `WPSECSCAN_PATCHSTACK_TOKEN` adds nothing in v2.9.1: the address it is
used with returns a web page, not data.

OSV.dev needs no key. The Wordfence API the scanner used is withdrawn.

## Opting out

```bash
# Stop the scheduler entirely:
wpsecscan schedule uninstall
```

`schedule pause` and `schedule resume` only write a flag that the scheduled scan
does not read. To stop scheduled runs, use `schedule uninstall`.

`WPSECSCAN_NO_NETWORK=1` skips some outside lookups. It does not stop the
scanner using the network.

## Privacy

- No telemetry. The scanner doesn't phone home.
- The binary-update check is a single GET against GitHub Releases. Use
  `--no-update-check` to turn it off on the command line; the GUI has no switch.
- The vulnerability download does not include your site list. Scanning a site
  does send its hostname to some outside services.
- Webhook subscriptions live ONLY on your machine
  (`~/.wpsecscan/cve_subscriptions.json`). No registration with us.

Known limits: https://wpsecscan.com/docs/#known-limits
