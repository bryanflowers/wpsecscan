# Compliance flows

WPSecScan has check-level mappings for **12 frameworks**:

- PCI-DSS 4.0 + NIST 800-53 Rev. 5 + ISO 27001
- HIPAA + SOC 2 + FedRAMP + GDPR Article references
- HITRUST CSF v11.4 + CMMC 2.0 + NIST CSF 2.0 + CIS Critical Controls v8 + ISO 27001:2022

ISO 27001 is counted twice, because the data holds two mappings for it.
JSON and HTML reports show the PCI DSS 4.0, NIST 800-53 and ISO 27001:2022
mappings.

Separately, OWASP Top 10 2021 and MITRE ATT&CK tags are on all checks but one, and
CWE and D3FEND tags are on most (not all). These are tag taxonomies, not
compliance frameworks. Cyber Essentials Plus and Essential 8 exist only as
scorecard helpers in `wpsecscan/compliance_v28.py`, not as per-check
mappings.

`wpsecscan emit` with `ce-plus`, `e8`, `hipaa-map` or `fedramp` counts every check that
has any result, "nothing found" included. A clean site is therefore shown with
failures: do not use these exports as evidence.

## Pick a framework lens

```
WPSECSCAN_COMPLIANCE_FRAMEWORK=hitrust wpsecscan https://yoursite.com --quiet
```

In PowerShell:

```powershell
$env:WPSECSCAN_COMPLIANCE_FRAMEWORK="hitrust"
wpsecscan https://yoursite.com --quiet
```

Valid values: `hitrust`, `cmmc`, `nist_csf`, `cis_v8`, `iso_27001_2022`.
The framework-audit check adds one note that the mapping is loaded. The note
mentions a `compliance_<name>` report section that does not exist. Without the
variable it says to pass `--compliance-framework`; there is no such option.

For a list of the mapped checks, scan the site first, then run:

```
wpsecscan compliance audit https://yoursite.com --framework hitrust
```

`--framework` takes soc2, iso, pci, nist, hitrust, cmmc, cis or csf; `soc2` lists
NIST 800-53 and ISO 27001 control numbers, not SOC 2 criteria. The list
reads the latest saved scan of the site. A check is marked FIRED if that scan
has any finding for it, info findings included, and clean if not. A check that
did not run also shows as clean.

## PCI 4.0 evidence file

If one of six known payment-plugin files answers with content (Stripe, WP
Simple Pay, two PayPal plugins, Square, Authorize.Net), a small evidence file
is written during a normal scan. A plugin file that answers with an empty page
does not count.

```
wpsecscan https://yoursite.com --quiet
```

The file is `~/.wpsecscan/pci_evidence/<host>.json`.
`WPSECSCAN_PCI_EVIDENCE_DIR` sets the parent folder; the file goes to
`pci_evidence/<host>.json` under it. The file holds the site address, the
payment plugins seen and five fixed control IDs. It is not an SAQ checklist.

## Where the mappings live

- `wpsecscan/data/check_tags.json` — OWASP / ATT&CK / CWE / D3FEND tags
- `wpsecscan/data/compliance_map.json` — PCI / NIST 800-53 / ISO 27001:2022
- `wpsecscan/data/compliance_extra.json` — HIPAA / SOC 2 / FedRAMP / GDPR
- `wpsecscan/data/compliance_v2.json` — HITRUST / CMMC / NIST CSF 2.0 / CIS v8 / ISO 27001:2022
