# CI / CD integration

## GitHub Actions

```yaml
name: WPSecScan
on:
  pull_request:
  schedule:
    - cron: "0 4 * * 1"   # Mondays 04:00 UTC
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: actions/setup-python@v6
        with:
          python-version: "3.12"
      - run: pip install wpsecscan
      - run: wpsecscan "${{ vars.TARGET_URL }}" --quiet --json-only --out reports --fail-on high
      - uses: actions/upload-artifact@v5
        if: always()
        with:
          name: wpsecscan-report
          path: reports/
```

## GitLab CI

```yaml
wpsecscan:
  image: python:3.12-slim
  script:
    - pip install wpsecscan
    - wpsecscan "$TARGET_URL" --quiet --json-only --out reports --fail-on high
  artifacts:
    when: always
    paths: [reports/]
```

## Jenkins

```groovy
pipeline {
  agent any
  stages {
    stage('WPSecScan') {
      steps {
        sh 'python3 -m venv .venv && .venv/bin/pip install wpsecscan'
        sh '.venv/bin/wpsecscan "${TARGET_URL}" --quiet --json-only --out reports --fail-on critical'
      }
    }
  }
  post {
    always { archiveArtifacts artifacts: 'reports/**' }
  }
}
```

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Nothing above low severity, or nothing at or above the `--fail-on` threshold |
| `1` | Medium findings (default exit-code logic), or the program failed |
| `2` | Critical or high findings, a finding at or above `--fail-on`, or a wrong option |
| `64` | No target given, for example an empty `TARGET_URL` |
| `130` | Ctrl+C |

`--fail-on LEVEL` overrides the default exit-code logic: the scan exits
`2` when any finding is at or above that severity. Templates
for GitLab CI, Jenkins and Azure DevOps are in the repository's `ci/`
directory. The GitLab and Jenkins ones run `git clone` in an image without git, so add
git to it. In the GitLab one also delete the lines `reports:` and `junit: reports/*.json`,
because GitLab expects XML there. In all three add `--quiet` to the scan command: without it
the scan of a normal WordPress site stops before it writes a report (v2.9.1). The Jenkins one installs as a user who may lack the
right to do so (not tried); it also expects the credentials `wpscan-token` and
`patchstack-token`. They require `WPSEC_TARGET` / `TARGET_URL` to be set and have
no default target. Only point them at sites you own or are authorised to test.
