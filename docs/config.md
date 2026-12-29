# Configuration files

Run the scanner from a folder you control. On the command line, a `.wpsecscan.toml` in
the current folder is loaded without asking, and it can switch on aggressive mode and the
ownership consent. The GUI does not read it.

Most state is under `~/.wpsecscan/` (`WPSECSCAN_HOME` moves it); debug logs,
GUI reports and OS schedule files can be elsewhere.

## Files

| File | Purpose | Editable |
|------|---------|----------|
| `sites.json` | Persistent site list for weekly scans and saved passwords, usually as plain text (see [weekly-scans](weekly-scans.md)) | yes (use `wpsecscan sites`) |
| `disabled_checks.json` | Checks the user has switched off | yes (GUI grid) |
| `bounty_cache.json` | OSINT lookup cache (24h TTL; file name is literal) | auto |
| `owned_targets.json` | Hosts you may run `--aggressive` against (`{"hosts": [...]}`) | yes (use `wpsecscan owned`) |
| `pci_evidence/<host>.json` | PCI evidence packs | auto |
| `plugins/*.py` | User-supplied custom checks | yes |
| `locales/<code>.json` | Your own translations; in v2.9.1 only the title of the GUI's Tools menu is translated | yes |

## Environment variables

| Var | Purpose |
|-----|---------|
| `WPSECSCAN_HOME` | Override config dir |
| `WPSECSCAN_NO_AI` | Switches off the `ai_assist` helpers; `ai-triage` and `ai-agent` ignore it |
| `WPSECSCAN_OPENAI_API_KEY` | OpenAI |
| `WPSECSCAN_ANTHROPIC_API_KEY` | Anthropic |
| `WPSECSCAN_OLLAMA_URL` | Ollama base URL |
| `WPSECSCAN_COMPLIANCE_FRAMEWORK` | Framework for the compliance-audit check (`hitrust`, `cmmc`, `nist_csf`, `cis_v8`, `iso_27001_2022`) |
| `WPSECSCAN_OWNED_TARGETS` | Hosts marked as owned for aggressive mode: comma-separated, `*.example.com` for subdomains, `1`/`true`/`*` for every target |
| `WPSECSCAN_PCI_EVIDENCE_DIR` | Parent folder for `pci_evidence/` |

## Owned targets (aggressive-mode consent)

Aggressive checks run only when the scanned site is marked as owned.
The consent is for the site you scan, but `websocket_fuzz` (only with the Python package
`websockets` installed) and `ssti` (only with an unusual kind of link on the home page) can also
send attack strings to hosts of other companies: see the
[known limits](https://wpsecscan.com/docs/#known-limits). `wpsecscan check disable websocket_fuzz`
and `wpsecscan check disable ssti` stop them.
Without consent the
aggressive checks are skipped and the report carries an info finding
(`consent_gate`). Consent comes from any of these:

1. `--owned` on the command line (explicit; always wins).
2. `WPSECSCAN_OWNED_TARGETS` in the environment.
3. The owned-targets file, managed with `wpsecscan owned add <host>`,
   `wpsecscan owned remove <host>` and `wpsecscan owned list`.
4. `owned = true` in the file given with `--config` or, without `--config`, in a
   `.wpsecscan.toml` in the current folder, which is loaded without asking.
5. Typing YES at the prompt, at an interactive terminal.
6. In the GUI, answering Yes in the dialog for aggressive mode.

### Daemon config (`wpsecscan --daemon config.yml`)

The daemon ignores the scan options of the command line. Each target entry can carry an `owned: true` key. Reading YAML needs the `yaml` extra
(`pip install "wpsecscan[yaml]"`, or `pipx install --force "wpsecscan[yaml]"`); without it, write the file as JSON.

```yaml
targets:
  - url: https://shop.example.com
    schedule: "0 */6 * * *"
    aggressive: true
    owned: true        # you own / are authorised to test this host
```

`aggressive: true` without consent (no `owned: true`, no env variable, no
owned-targets entry) runs without the aggressive checks, and the daemon logs
one warning per such target at startup. Aggressive checks are also dropped, with no note in the report, when the response headers show
Cloudflare or Sucuri, or a `Server` header names Akamai,
unless `WPSECSCAN_OVERRIDE_WAF_DERATE=1` is set.

## Inspecting config

```
wpsecscan export-config              # saved settings, profiles, disabled checks, env variables;
                                     # shows proxy passwords and webhook addresses: do not share it
wpsecscan config validate daemon.yml # lint a daemon YAML config; it does not find every fault
wpsecscan doctor                     # optional deps + tokens audit
```

Keep `~/.wpsecscan/` private: it can hold API tokens and the credentials vault.
