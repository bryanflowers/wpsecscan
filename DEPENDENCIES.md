# Dependencies

The lists here follow [pyproject.toml](pyproject.toml). Some integrations are
optional extras. A few optional imports are not covered by any extra.

## Required

| Package | Used for |
|---------|----------|
| `httpx[http2]>=0.27,<0.29` | HTTP client |
| `jinja2>=3.1,<4` | HTML report templates |
| `rich>=13.7,<14` | Console output |
| `openpyxl>=3.1,<4` | Excel (`.xlsx`) export |
| `keyring>=24,<26` | OS keyring for `wpsecscan creds` |
| `tomli>=2,<3` (Python 3.10 only) | Reading TOML config files |

## Optional extras

Install with `pip install "wpsecscan[<extra>]"` or `pip install "wpsecscan[all]"`.
`[ui]` and `[all]` need Python 3.10 to 3.14. After a pipx install use
`pipx install --force "wpsecscan[<extra>]"`.

| Extra | Packages | What uses them, and what does not |
|-------|----------|-----------------------------------|
| `pdf` | reportlab | PDF executive and attestation reports. Without it you get HTML. |
| `browser` | playwright | Headless DOM-XSS check and headless YAML templates. |
| `yaml` | pyyaml | Reading YAML files (daemon, config, policy, workflows, templates). |
| `ops` | redis, bcrypt | redis is for `wpsecscan worker` (a URL queue). bcrypt is installed but not imported. |
| `ui` | Pillow, pystray | System tray icon. Pillow also draws the risk history chart in the executive PDF. |
| `security` | defusedxml | XML parsing in `wpsecscan import-pentest`. Without it a warning is printed and the standard library parser is used. |
| `aws` | boto3 | A library function for AWS Security Hub. No command reaches it. |
| `tts` | gTTS, pyttsx3 | `wpsecscan audio-summary` and speech in the GUI. |
| `push` | pywebpush | A library function for web push. No command reaches it. |
| `test` | pytest | The test suite. Running the tests needs the `test` and `yaml` extras. |
| `all` | | Every extra except `test`. |

## Imported but in no extra

Install these by hand if you want the part that uses them. After a pipx install use
`pipx inject wpsecscan PACKAGE`.

| Package | Used by |
|---------|---------|
| dnspython | DNS checks (DNSSEC, MX records) |
| cryptography | TLS certificate analysis |
| websockets | WebSocket fuzz check |
| qrcode and Pillow | QR code in the GUI |
| python-docx | DOCX report |
| httpx-socks or socksio | SOCKS proxies (`--proxy socks5://...`) |
| sigstore | Do not install it for `wpsecscan verify-release`: the command cannot use current versions. Install `cosign` instead. |
| plyer | Desktop notifications in the GUI |
| tkinterdnd2 | Do not install it: dropping files does not work, and with it the window for several targets opens without its buttons. |
| darkdetect | Reading the dark mode setting of the system; there is a fallback |
| pywin32 | Sealing saved passwords on Windows (`wpsecscan sites`); only the last one saved can be read back |
| fido2 | Functions in `hardware_keys.py` |
| google-cloud-securitycenter | A library function for Google Security Command Center. No command reaches it. |
| psutil | `observability.py`, a module that nothing imports |
| numpy, packaging | Used where present; nothing needs them |

## Python versions

Python 3.10 or newer. CI tests Python 3.10 to 3.13 on Ubuntu and Windows.

## Updates

Version ranges have upper bounds (for example `httpx>=0.27,<0.29`). Dependabot
opens weekly pull requests for pip and GitHub Actions; a person merges them.
The settings are in [.github/dependabot.yml](.github/dependabot.yml).

## Licences

The packages we require directly are BSD or MIT licensed. WPSecScan itself is
AGPL-3.0-or-later.

## Printing an SBOM

```bash
wpsecscan --sbom out.json
```

This writes a CycloneDX 1.5 SBOM of the Python environment it runs in. It lists
each installed distribution with version and purl, and a license string where
the package metadata has a License field.

## Reporting a vulnerable dependency

If a dependency we use has a known vulnerability, report it. See
[SECURITY.md](SECURITY.md).
