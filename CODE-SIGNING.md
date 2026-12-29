# Code-signing the WPSecScan binaries

Releases are not Authenticode-signed. Windows SmartScreen may warn that the
publisher is unknown.

## What is signed instead

Each release from v2.2.0 on carries `SHA256SUMS.txt`, Sigstore `.sig` and
`.pem` files and a CycloneDX SBOM. `SHA256SUMS.txt` and the SBOM are not signed
themselves, and the SBOM lists the packages of the computer that signed the
release, not the scanner's dependencies. A Sigstore signature shows that a file was
signed by a run of this repository's release-attestation workflow. Windows
SmartScreen ignores it. To check a download, see
[docs/verify-release.md](docs/verify-release.md).

The repository also has a Defender exclusion helper,
`scripts/add-defender-exclusion.ps1`.

## Signing your own build

If you build the `.exe` files yourself with `build.ps1` and have a code-signing
certificate, you can sign them with `signtool` from the Windows SDK. A
signature shows a publisher name; SmartScreen may still warn.

This PowerShell example is untested:

```powershell
signtool sign /a /tr http://timestamp.sectigo.com /td sha256 /fd sha256 dist\wpsecscan.exe
signtool sign /a /tr http://timestamp.sectigo.com /td sha256 /fd sha256 dist\wpsecscan-gui.exe
signtool verify /pa /v dist\wpsecscan.exe
```
