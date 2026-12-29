# Contributing to WPSecScan

Thanks for your interest in contributing. This document covers the basics:
how to set up locally, what we accept, and the no-surprise rules for new
checks.

## Quick start (local dev)

```bash
git clone https://github.com/bryanflowers/wpsecscan
cd wpsecscan
python3 -m venv .venv        # Windows: python -m venv .venv
. .venv/bin/activate         # Linux / Mac
# .venv\Scripts\Activate.ps1  # Windows PowerShell
pip install -e ".[test,yaml]"

pytest -q                    # all tests should pass
pip install ruff==0.8.4
ruff check wpsecscan tests   # lint, same rules as CI
python run.py --demo         # writes sample reports from made-up findings; no checks run
python run_gui.py            # GUI
```

Add tests with every pull request. If you add a check, add a happy-path
test in `tests/test_round_<latest>.py` or a new file under `tests/`.

## What we accept

✅ **Yes:**
- New defensive checks for WordPress (CVE matching, misconfiguration
  detection, fingerprinting)
- New reporters (export formats, dashboards, CI integrations)
- Bug fixes, perf improvements, test coverage
- Doc / translation contributions
- New integrations with public threat-intel feeds (CISA KEV, EPSS,
  VirusTotal, OTX, etc.). A new feed that needs a key must be opt-in
  through a token flag.
- New GUI windows, themes, language packs

❌ **No:**
- **Password brute force.** The one login-guessing check is
  aggressive-only and tries 10 fixed shipped defaults. The deep-throttle
  check measures rate limits with a synthetic non-existent user and a
  fixed wrong password.
- **Exploitation** beyond the read-only follow-up requests of `--prove`. The exploit
  playbook prints commands; the scanner does not execute them.
- **Bypasses for detection** (timing evasion designed to slip past
  intrusion-detection systems on third-party infrastructure). WPSecScan
  is for sites you own; if you need to evade detection, you don't have
  authorisation.
- **Mass targeting** beyond multi-target file mode. No worm-style spread,
  no auto-discovery of "all WordPress sites in /16".
- **Supply-chain attacks.** Self-explanatory.

If you're unsure, **open an issue or draft PR first** before doing the
work — easier to redirect early.

## New-check checklist

If you're adding a check at `wpsecscan/checks/<id>.py`:

- [ ] Start with `python scripts/new-check.py` (options `--id`, `--title`,
      `--aggressive`, `--description`). It writes the module from
      `wpsecscan/checks/_template.py`
- [ ] Module exports `async def check(client, ctx) -> list[Finding]`
- [ ] Every `Finding(severity=...)` uses one of: `info|low|medium|high|critical`
- [ ] Checks that need a token gate on `ctx.get("<token_name>")` and emit
      an info-level "skipped (no token)" finding when missing
- [ ] Registered in `wpsecscan/checks/__init__.py`: import `check` and add
      `(id, display name, function, aggressive)` to `ALL_CHECKS`
- [ ] Aggressive check: set the `aggressive` flag to `True`; the scanner
      then skips it unless aggressive mode is on. Also add its id to
      `AGGRESSIVE_IDS` in `wpsecscan/scanner.py`
- [ ] Tag entry added to `wpsecscan/data/check_tags.json` with `owasp`,
      `owasp_label`, `attack`, `attack_label`; `cwe` and `d3fend` are
      optional
- [ ] Compliance entry added to `wpsecscan/data/compliance_map.json`
- [ ] Optional: add reference URLs to `wpsecscan/data/references.json`; they
      appear on the check's docs page
- [ ] `python scripts/lint-checks.py` reports no issues, and
      `python scripts/generate-docs.py` has regenerated `docs/checks/`
- [ ] Pinned counts updated in `tests/test_claims_check.py`,
      `tests/test_export_site_data.py` and `tests/test_generate_docs.py`,
      and the numbers in the README and docs
- [ ] Test in `tests/test_round_*.py` covering at least the happy-path
      response and the skip path (if gated)
- [ ] If the check does meaningful work an end user should SEE happen,
      emit one `activity.emit("category", "...")` event at the
      definitive-success point (see [activity.py](wpsecscan/activity.py))

## Pull-request process

1. Fork + branch off `main`. Branch name: `feat/<short-slug>` or `fix/<short-slug>`.
2. Run `pytest -q` locally — must pass green.
3. Open the PR; the GitHub Actions tests workflow runs `pytest` and `ruff`.
4. CODEOWNERS auto-requests review for any change to active-payload
   checks (`sqli.py`, `default_creds.py`, `path_traversal.py`, etc.).
5. Open an issue if you get no answer.

## Commit style

- Short imperative subject (`add cloudfront fingerprint check`)
- Wrap body at 72 chars
- Reference issues with `Fixes #123`
- One logical change per commit; squash trivial fixups before review

## Code style

- 4-space indent, no trailing whitespace
- Type hints everywhere except trivial helpers
- Prefer `pathlib.Path` over `os.path`
- Async checks must respect `is_cancelled` if scanner exposes it (it does)
- No bare `except:` — use `except Exception` with `# noqa: BLE001` only if
  you really need to swallow everything
- Wide try/except around imports is OK (`try: from .X import Y; except ImportError: ...`)

## Releases

Maintainers only. See `scripts/release.ps1`.

## Code of Conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md). Be
nice. Report violations to contact@wpsecscan.com.

## Security issues

Report privately — see [SECURITY.md](SECURITY.md). Do not open a public
issue.
