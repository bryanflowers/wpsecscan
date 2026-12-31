# Verify a WPSecScan release

Round-64 Group D — every release from v2.2.0 on ships with:

| Artifact | What it proves |
|----------|----------------|
| **SHA256SUMS.txt** | byte-for-byte integrity of every binary |
| **`<binary>.sig` + `<binary>.pem`** | Sigstore keyless signature — shows that the file was signed by a run of the release-attestation workflow in `bryanflowers/wpsecscan`, not by a third party. The workflow signs the assets already attached to the release; it does not build them |
| **GitHub build-provenance attestation** | GitHub artifact attestation recording the workflow run that attested the file; check with `gh attestation verify` |
| **`sbom.cyclonedx.json`** | CycloneDX list of the Python packages in the environment of the workflow run that signed the release. It is not a list of the scanner's own dependencies |

## Quick verify (recommended)

Just check the SHA256:

```bash
# Linux / Git Bash on Windows
sha256sum -c --ignore-missing SHA256SUMS.txt
# macOS
shasum -a 256 --ignore-missing -c SHA256SUMS.txt
# prints "OK" for each file you downloaded
```

PowerShell:

```powershell
Get-FileHash wpsecscan.exe -Algorithm SHA256
# compare the output against the matching line in SHA256SUMS.txt
```

## Full Sigstore verify (paranoid mode)

This checks that the .exe was signed by a run of our release-attestation
GitHub Action — not by a workflow in another repository.

In Linux, macOS or Git Bash (in PowerShell write the command on one line, without `\`):

```bash
# Install cosign once (e.g. via your OS package manager or the Sigstore
# release page), or build it with Go:
go install github.com/sigstore/cosign/v2/cmd/cosign@latest

# Verify
cosign verify-blob wpsecscan.exe \
  --signature wpsecscan.exe.sig \
  --certificate wpsecscan.exe.pem \
  --certificate-identity-regexp 'https://github\.com/bryanflowers/wpsecscan/\.github/workflows/release-attestation\.yml@refs/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# Output: "Verified OK"
```

The pattern is pinned to the release-attestation workflow path and accepts
any git ref, because that workflow can run on a release (`refs/tags/...`)
or be started by hand from `main` (`refs/heads/main`). It would also
accept a run of that workflow from another branch of this repository.
The v2.9.1 and v2.9.2 assets were signed from `refs/heads/main`.

Tested on 30 December 2026 with cosign 3.1.7 on the v2.9.2
`wpsecscan.exe`: the command prints `Verified OK`, after two notices that
`--signature` and `--certificate` are deprecated.

## GitHub build-provenance attestation verify

Releases carry GitHub artifact attestations. The attestation workflow
attests the artifacts it downloads from the release; there is no
separate attestation file on the release page.

```bash
# Needs the GitHub CLI (gh), logged in to a GitHub account (gh auth login)
gh attestation verify wpsecscan.exe --owner bryanflowers
```

A successful run exits with status 0. Add `--format json` to see the
workflow, the git ref, the commit and the run that attested the file.
It does not prove that the file was built from the tagged source in
that run.

## Build from source yourself (most paranoid)

The strongest check is not to run our binary at all: clone the tagged
source, read it, and install it. We have not shown that the published
.exe can be rebuilt byte for byte, so do not treat a different hash on
your own PyInstaller build as a sign of tampering.

```
git clone --branch v2.9.3 https://github.com/bryanflowers/wpsecscan.git
cd wpsecscan

# Linux / macOS (needs Python 3.10 or newer; Debian and Ubuntu also python3-venv)
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/wpsecscan --help

# Windows
python -m venv .venv
.venv\Scripts\pip install -e .
.venv\Scripts\wpsecscan --help
```

## The WP companion plugin

The plugin source lives in `wp-plugin/wpsecscan-companion/` in the
repository. It is not attached to releases as a separate asset, so there is
no companion-plugin signature to verify; review the source or use the
tagged repository checkout.

## Trust signals summary

WPSecScan publishes:
- ✓ **GitHub build-provenance attestations** on release artifacts (round-64 #32)
- ✓ **Sigstore keyless signatures** on the executables, the wheel and the sdist (round-64 #34)
- ✓ **CycloneDX SBOM** per release, from v2.2.0 on (round-64 #35)
- ✓ **OSSF Scorecard** workflow (round-64 #36) — `.github/workflows/ossf-scorecard.yml`
- ✓ **security.txt** at `.well-known/security.txt` (round-64 #38)
- ⏳ **CII Best Practices** badge (round-64 #37 — no badge yet)
- ⏳ **Annual third-party audit** (round-64 #39 — planned for v3.0)
- ⏳ **E&O insurance** (round-64 #40 — under consideration)
- ⏳ **EV code-signing certificate** (round-64 #31 — pending budget approval)
