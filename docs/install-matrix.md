# WPSecScan installation matrix

This page covers PyPI, the GitHub release assets and a source
install. Pick the one that fits your platform.

## pip (Windows, macOS, Linux)

```bash
pip install wpsecscan
wpsecscan --version
```

PyPI: <https://pypi.org/project/wpsecscan/>. Needs Python 3.10+.

Homebrew, Debian (from 12) and Ubuntu (from 23.04) refuse `pip install` outside a virtual
environment. There, install [pipx](https://pipx.pypa.io/) first and use
`pipx install wpsecscan`.

## Windows binaries (no Python needed)

1. Download `wpsecscan.exe` and `wpsecscan-gui.exe` (each about 22 MB) from
   <https://github.com/bryanflowers/wpsecscan/releases/latest>
2. Put them into a folder, for example `C:\Tools\`. To run `wpsecscan` from any other
   folder, add that folder to your PATH; otherwise type the full path.
3. Verify them (the binaries are not code-signed, so SmartScreen may warn):
   ```powershell
   gh attestation verify wpsecscan.exe --owner bryanflowers
   ```
   `gh` must be logged in to a GitHub account (`gh auth login`). The `cosign verify-blob` and `SHA256SUMS.txt` checks are in
   [verify-release.md](verify-release.md).

The release also carries the wheel, the sdist, `SHA256SUMS.txt`, the
`.sig`/`.pem` Sigstore files and `sbom.cyclonedx.json`.

## From source

```bash
git clone https://github.com/bryanflowers/wpsecscan
cd wpsecscan
python3 -m venv .venv && source .venv/bin/activate   # Linux / macOS (Debian, Ubuntu: needs python3-venv)
pip install -e ".[all]"   # Python 3.10 to 3.14; on 3.15 use: pip install -e .
wpsecscan --demo
```

## Containers (build it yourself)

The repository has a `Dockerfile` and a `docker-compose.yml`. Build the
image locally:

```bash
docker build -t wpsecscan .
docker run --name wps wpsecscan https://example.com --quiet --out reports
docker cp wps:/home/wpsec/reports .
docker rm wps
```

With compose, set the target in `docker-compose.yml` (or `WPSEC_TARGET` in
a `.env` file) and run `docker compose run --rm wpsecscan`. As shipped, this
command runs the scan, then ends in an error and writes no report. To fix it,
add `--quiet` under `command` and `WPSECSCAN_ALLOW_ANY_OUT: "1"` under
`environment` in `docker-compose.yml`. On Linux the `./reports` folder must also be writable by
user ID 10001. The command also passes `--aggressive`, which needs ownership
consent.

## Verifying

The v2.9.1 release carries `SHA256SUMS.txt` and Sigstore `.sig`/`.pem`
files. See [verify-release.md](verify-release.md).

## Per-channel verification

| Channel | Verifies as |
|---------|-------------|
| .exe / wheel / sdist direct | `gh attestation verify` + Sigstore `.sig`/`.pem` + `SHA256SUMS.txt` (see verify-release.md) |
| source | `git` tag; install from source (see verify-release.md) |
