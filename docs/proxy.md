# Proxy support

`--proxy` covers the scanner's main HTTP client only. It does not hide your IP
address: some checks connect directly, to the target and to third parties.

The proxy URL can be:

- HTTP proxy: `http://proxy.example:8080`
- HTTPS proxy: `https://proxy.example:8443`
- SOCKS5 (e.g. Tor): `socks5://127.0.0.1:9050`

## CLI

```bash
# Single scan via SOCKS5 (e.g. local Tor):
wpsecscan https://example.com --quiet --proxy socks5://127.0.0.1:9050

# HTTP proxy with auth (password URL-encoded automatically):
wpsecscan https://example.com --quiet --proxy http://proxy.example:8080 --proxy-auth alice:s3cret
```

Always write `http://`, `https://` or `socks5://` in front of the proxy address. With `--proxy-auth`
and an address without it, v2.9.1 drops the proxy without a message. Unless
`HTTPS_PROXY` (for `https://` sites), `HTTP_PROXY` (for `http://` sites) or `ALL_PROXY` is
set, it then connects directly from your address.

For SOCKS5 you need the optional socksio dep:

```bash
pip install "httpx[socks]"              # adds socksio
pipx inject wpsecscan socksio           # for a pipx install
```

The Windows `.exe` does not contain it, so SOCKS5 does not work there.

## Environment variables (auto-detected)

These are read **without** a flag:

| Var | Purpose |
|-----|---------|
| `WPSECSCAN_PROXY_URL` | Same as `--proxy` |
| `WPSECSCAN_PROXY_AUTH` | Same as `--proxy-auth` (`user:pass`) |
| `HTTP_PROXY` | httpx auto-detects; for `http://` sites only |
| `HTTPS_PROXY` | httpx auto-detects; for `https://` sites |
| `ALL_PROXY` | httpx auto-detects |
| `NO_PROXY` | httpx auto-detects (comma-separated hostnames) |

`--daemon` and `--api-server` ignore `--proxy` and `--proxy-auth`; they use these
variables. `--continuous`, `wpsecscan only` and `wpsecscan refix` use neither `--proxy`
nor the two `WPSECSCAN_` variables, but they do use the other four. Checks that open a
connection of their own ignore `--proxy` and the two `WPSECSCAN_` variables. Their web
requests still follow `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`, but some ignore
`ALL_PROXY`. Raw connections, such as those of the TLS checks, use no proxy at all.

Resolution order: explicit `--proxy` → `WPSECSCAN_PROXY_URL` → standard
proxy env vars.

## Per-site proxy (multi-site dashboard)

Different sites can use different proxies:

```bash
# Site A scanned via Tor:
wpsecscan sites add https://a.example --weekly --proxy socks5://127.0.0.1:9050

# Site B scanned via corporate HTTP proxy:
wpsecscan sites add https://b.example --weekly --proxy http://corp-proxy:3128 --proxy-auth alice:s3cret

# Site C has no proxy of its own:
wpsecscan sites add https://c.example --weekly
```

Each site's proxy lives in `~/.wpsecscan/sites.json`. Treat the proxy-auth
password as stored there in plain text. It is sealed only on Windows
with `pywin32`, which `pip install wpsecscan` does not pull in. When sealing works, every stored secret goes to the same blob file, so
only the last one saved can be read back.

## Verifying the proxy is in use

Read the proxy's own log. Requests that go direct do not appear in it.

## GUI

**Tools > Proxy settings...** asks for the proxy URL (leave it blank to
disable), then for an optional `user:pass`.

- The setting applies to the current session only. Saving a blank URL does not
  drop a proxy already set in this session; restart the GUI.
- The IP shown after saving is not proof that the proxy is used: that test does
  not use the setting you entered.
- Both values are saved in plain text in `~/.wpsecscan/config.json`.

## Common gotchas

- **`ImportError: socksio`**: install `socksio` (see [CLI](#cli)).
- **Tor browser's port (9150)** vs **Tor daemon's port (9050)** —
  the browser bundle runs SOCKS on `127.0.0.1:9150`; the standalone
  daemon defaults to `127.0.0.1:9050`. Easy to confuse.
- **Corporate proxies stripping HTTPS** — many corporate MITM proxies
  re-sign certificates. The scanner will fail TLS verification.
  Point the environment variable `SSL_CERT_FILE` at a CA bundle that holds
  your company's root certificate (read in the code, not tried). `--insecure`
  switches certificate checks off in the main HTTP client: use it last.
- **Slow scans** — proxies add latency. Drop `--concurrency` from the
  default 10 to 3-4 over a slow proxy.

## Privacy note

The scanner connects to several public-internet endpoints in addition
to your target. This list is not complete:

- Wordfence Intelligence (CVE DB)
- Patchstack (CVE DB, if token set)
- OSV.dev (CVE DB fallback, finds nothing in v2.9.1)
- GitHub (update check; `--no-update-check` turns it off for a command-line scan)
- crt.sh (certificate transparency lookups)
- api.wordpress.org (latest WordPress version, core checksums)
- HackerOne, Bugcrowd and Intigriti (asked in a default scan)
- Have I Been Pwned (only with a token)
- AbuseIPDB (only with a token)
- The Tor exit list, check.torproject.org (only with `--companion-token`, or when a
  proxy is saved in the GUI)

**A proxy does not hide your IP address:** some requests to the target and to
third parties go direct. `WPSECSCAN_NO_NETWORK=1` stops some third-party
lookups, not all. Full list of limits:
<https://wpsecscan.com/docs/#known-limits>
