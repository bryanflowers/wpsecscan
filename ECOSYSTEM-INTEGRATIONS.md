# Developer ecosystem integrations

What exists in the repository today, and what is only a sketch. Nothing
on this page is published to a package manager or marketplace; the real
distribution channels are PyPI (`pip install wpsecscan`), the GitHub
release assets, and a source install.

The folders `ansible`, `datadog`, `grafana`, `installer`, `openapi`, `postman`,
`prometheus`, `sdks` and `sentinel` hold code that does not work with v2.9.1.

## VS Code extension

**Status:** source in the repository, not published to the VS Code
marketplace. Two directories: `vscode-extension/` (sidebar findings tree,
diagnostics; see its README) and `editor/vscode/` (an unfinished
sketch without a build set-up; it does not run as it is). The scan command of the
first starts the scanner without `--quiet`, so with v2.9.1 it writes no report for a
normal WordPress site. Run the scan yourself with `--quiet` in the project folder.

## Browser extension and mobile app

**Status:** two browser-extension sources: `browser-extension/` (overlay on
wp-admin) and `editor/browser-extension/` (right-click scan launcher).
Neither works with v2.9.1; see the
[known limits](https://wpsecscan.com/docs/#known-limits).
`editor/mobile-app/README.md` is a design note. None of these is published.

## Mac `.app` / Linux `.deb` / `.rpm`

**Status:** not provided. There are no build scripts or packages for these.
On macOS and Linux install with `pip install wpsecscan`, or with `pipx install wpsecscan`
where the system refuses pip outside a virtual environment. If you want a
frozen binary, `build.ps1` builds the Windows executables with PyInstaller.

## CI templates

**Status:** templates for GitLab CI, Jenkins and Azure DevOps are in
`ci/` (`gitlab-ci.yml`, `Jenkinsfile`, `azure-pipelines.yml`). They are
templates with no default target. In all three, add `--quiet` to the scan command: without it
v2.9.1 writes no report on a normal WordPress site. In the GitLab one, delete the lines `reports:` and
`junit: reports/*.json`: GitLab expects XML there. Set the target: set `WPSEC_TARGET` (or the
Jenkins `TARGET_URL` parameter) to a site you own or are authorised to
test. Native plugins (Jenkins HPI, GitLab catalogue entries) are not
built.

## Web UI (SaaS dashboard)

**Status:** not built. The embedded HTTP API server (`--api-server`)
provides a backend a web UI could use; the existing HTML reports and GUI
cover the dashboard use case.

## Mobile app for alerts

**Status:** not built. Webhook notifications and `wpsecscan push chat`
(Mattermost / RocketChat / Telegram) cover mobile via normal chat-app push
notifications.

## Splunk / Datadog

**Status:** `wpsecscan/siem.py` forwards to Splunk HEC and Datadog; a
packaged Datadog tile or Splunk App is not built.

## Tracking these as issues

If you want any of the unbuilt items prioritised, open a GitHub issue
with the use case.
