# G4 — Distributed scanning

To scan many sites, use `--file`, and `--site-concurrency N` to scan several
sites at once. There is no coordinator. `wpsecscan worker` can take URLs from
a Redis list that you fill.

## Patterns

### 1. Multi-target file (single host)

```
wpsecscan --file targets.txt --quiet --site-concurrency 5 --dashboard --out reports/
```

- One URL per line in `targets.txt`, each with `https://` (blank lines and lines starting with `#` are
  ignored).
- Each target gets its own JSON and HTML report in the output folder. The folder
  must be under the current folder or your home folder.
- `--dashboard` writes one HTML page with the risk scores of all targets in the
  run.
- `--quiet` is needed in v2.9.1: without it the scan of a normal WordPress site stops before
  it writes a report, and the sites after it are not scanned.
- For many targets, raise `--site-concurrency`.

### 2. Several hosts

Split the target list and run one part on each host:

```
# host A
wpsecscan --file targets.shard-1-of-4.txt --quiet --dashboard --out reports/

# host B
wpsecscan --file targets.shard-2-of-4.txt --quiet --dashboard --out reports/
```

Each host writes its own dashboard (`--dashboard`); there is no command to merge
them.

### 3. GitHub Actions matrix

A sketch, not tested. It leaves out the checkout and install steps.

```yaml
strategy:
  matrix:
    shard: [1, 2, 3, 4]
steps:
  - run: wpsecscan --file targets.shard-${{ matrix.shard }}.txt --quiet --dashboard --out reports/
  - uses: actions/upload-artifact@v4
    if: always()
    with:
      name: reports-${{ matrix.shard }}
      path: reports/
```

Each shard writes its own dashboard.

### 4. Daemon mode (--daemon CONFIG.yml)

For recurring scans, `--daemon` reads a list of targets with cron expressions
and runs on one host. It takes a JSON config, or YAML with the `yaml` extra.

```
wpsecscan --daemon config.yml
```

```yaml
targets:
  - url: https://your-wp-site.com
    schedule: "0 3 * * *"        # cron: daily at 03:00 UTC
    aggressive: false
    fail_on: high                # send a webhook message from this severity on
  - url: https://shop.your-wp-site.com
    schedule: "0 */6 * * *"      # every 6 hours
    aggressive: true
    owned: true                  # you own or are authorised to test this host
    fail_on: critical
out_dir: ./reports
# webhook_url: https://hooks.slack.com/services/...
```

Schedules are read in UTC. Aggressive checks run only with `owned: true` or an
ownership entry (`wpsecscan owned add <host>` or `WPSECSCAN_OWNED_TARGETS`);
without one the target gets a default scan. Aggressive checks are also dropped, with no note in the report, when the response headers show
Cloudflare or Sucuri, or a `Server` header names Akamai,
unless `WPSECSCAN_OVERRIDE_WAF_DERATE=1` is set.

### 5. Redis queue (`wpsecscan worker`)

The worker needs the `ops` extra. It reads `REDIS_URL` (default
`redis://localhost:6379/0`).

```
redis-cli lpush wpsecscan:urls https://your-wp-site.com
wpsecscan worker --queue wpsecscan:urls --out reports/
```

The worker runs a default scan of each URL and writes a JSON report. It refuses
entries that do not start with `http://` or `https://`, and it stops a scan
that takes longer than 10 minutes without a report. It runs until you press
Ctrl+C.
