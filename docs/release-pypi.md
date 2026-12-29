# Publishing wpsecscan to PyPI

This guide is the one-time setup + per-release runbook for the PyPI
release pipeline. The workflow at
[`.github/workflows/pypi-publish.yml`](../.github/workflows/pypi-publish.yml)
implements both **TestPyPI dry runs** (for verifying the build) and **real
PyPI publishes** (the user-facing release).

## Auth model (as shipped)

Both indexes use **PyPI Trusted Publishing** (OIDC); no token is stored.

## One-time setup

1. Create accounts on both pypi.org and test.pypi.org.
2. Configure a Trusted Publisher for `pypi-publish.yml` on each (owner and
   repository as in the address of this repository on GitHub, environment
   `pypi` on PyPI and `testpypi` on TestPyPI).
3. Create the GitHub Actions environments `pypi` and `testpypi`. Optional
   but recommended: add a **required reviewer** to the `pypi`
   environment so real releases require a manual approval click.

## Per-release runbook

Every release follows the same four steps.

### Step 1 — bump the version

1. Run the bump script. It updates `pyproject.toml` and the files listed in its
   `RULES`; version numbers in the documents are changed by hand:
   ```bash
   python scripts/bump-version.py --set X.Y.Z
   ```
2. Update `CHANGELOG.md` — move the `[Unreleased]` heading down and
   insert a new `## [vX.Y.Z] — YYYY-MM-DD` section above it.
3. Commit with `chore(release): vX.Y.Z` and push.

### Step 2 — TestPyPI dry run

Verify the package builds + validates + uploads cleanly:

```bash
gh workflow run pypi-publish.yml -F environment=testpypi
```

Watch the run:

```bash
gh run watch
```

Once green, smoke-install from TestPyPI in a clean venv:

```bash
python -m venv /tmp/wpsec-smoke
source /tmp/wpsec-smoke/bin/activate
pip install -i https://test.pypi.org/simple/ \
            --extra-index-url https://pypi.org/simple/ \
            wpsecscan==X.Y.Z
wpsecscan --version
```

If anything fails (most commonly: PyPI metadata complaint about the
`README.md` content-type), fix forward in a new commit + re-run the dry run.

### Step 3 — real publish

Once the TestPyPI dry run is clean:

```bash
gh workflow run pypi-publish.yml -F environment=pypi
```

If you configured a required reviewer on the `pypi` environment, GitHub
will hold the workflow at the **Publish to PyPI (real)** step until you
click **Review deployments** and approve it.

### Step 4 — verify on real PyPI

```bash
python -m venv /tmp/wpsec-real
source /tmp/wpsec-real/bin/activate
pip install wpsecscan==X.Y.Z
wpsecscan --version
```

Also create a GitHub release tag pointing at the version commit. Upload the
.exe, wheel and sdist when you create the release. `build.ps1` puts the .exe
files in `dist/`. Fetch the wheel and sdist of the publish run into the same
folder with `gh run download`; the workflow keeps them for 3 days.

```bash
git tag -a vX.Y.Z -m "vX.Y.Z"
git push origin vX.Y.Z
gh release create vX.Y.Z --notes-from-tag dist/*.exe dist/*.whl dist/*.tar.gz
```

The `release-attestation.yml` workflow signs what is attached, and adds
`SHA256SUMS.txt`, the `.sig`/`.pem` files and the SBOM.

## Common failures

| Symptom | Cause | Fix |
|---|---|---|
| The publish job passes but no new file appears | The file was already published and the workflow sets `skip-existing: true` | Bump the version |
| `400 'summary' field must be 512 characters or less` | pyproject.toml `description` is too long | Shorten `description` in pyproject.toml. The README handles the long form |
| `README content-type` complaint | Long-description format wrong | Ensure `[project] readme = "README.md"` in pyproject.toml; PyPI infers content-type from the extension |

## Hardening for production

- Enable PyPI 2FA on the account that owns the project.
- Enable the **Required reviewers** rule on the `pypi` GitHub
  environment so no single commit can ship a release unattended.
- The actions in `pypi-publish.yml` are pinned to commit SHAs.
- After the first real publish, snapshot the SHA256 of the released
  `.whl` and `.tar.gz` somewhere offline — Sigstore signatures
  cover this, but a manual hash is a good last-line check.
