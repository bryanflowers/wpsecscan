# WPSecScan

Defensive WordPress security scanner with **294 checks**, optional AI
features (your own key), and check-level mappings for 12 frameworks
(including HITRUST, CMMC, NIST CSF 2.0, CIS v8 and ISO 27001). CLI and GUI,
runs on your machine. ISO 27001 is counted twice, because the data holds two
mappings for it. JSON and HTML reports show PCI DSS 4.0, NIST 800-53 and
ISO 27001:2022.

[GitHub](https://github.com/bryanflowers/wpsecscan) · [Latest release](https://github.com/bryanflowers/wpsecscan/releases/latest) · [Issues](https://github.com/bryanflowers/wpsecscan/issues)

## 60-second start

1. [Install](install.md) — download the .exe or pip install
2. [First scan](first-scan.md) — `wpsecscan https://yoursite.com --quiet`
3. [GUI](gui.md) — double-click `wpsecscan-gui.exe`

## Guides

- [Install + uninstall](install.md)
- [Authenticated scans (login as admin)](auth.md)
- [Weekly scans](weekly-scans.md)
- [WP companion plugin](wp-plugin.md) — install in your WordPress for richer data
- [Compliance flows](compliance.md) — PCI 4.0, HITRUST, CMMC, NIST CSF, CIS v8, ISO 27001:2022
- [AI / LLM features](ai.md) — bring your own key. Some AI calls mask personal data; others send the site address as it is.
- [CI / CD integration](ci.md)

## Reference

- [Every check explained](checks/) — auto-generated from source
- [CLI flags](cli.md)
- [Configuration files](config.md)
- [Plugin authoring (write your own checks)](plugin-authoring.md)
- [Known limits](https://wpsecscan.com/docs/#known-limits)

## Why WPSecScan

vs. paid SaaS scanners:
- The scanner runs on your machine. A default scan also sends the site's hostname to outside services, and AI features send finding data to the provider you choose.
- **AGPLv3 + open source** — audit the code, fork it
- **294 checks**
- **no per-site pricing** — scan unlimited sites
- Optional AI features using your own OpenAI, Anthropic or Ollama set-up.
