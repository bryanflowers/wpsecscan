# GUI walkthrough

Launch: double-click `wpsecscan-gui.exe` (or `python -m wpsecscan.gui`).

## First run

A welcome tour appears (skippable). Its five steps cover the URL box, scan
profile, Scan button, saving reports and more tools.

## Layout

```
┌────────────────────────────────────────────────────┐
│ URL: [_______________________________] [Scan]      │  ← top bar
│ [ ] Aggressive mode                                │
├──────────────────┬─────────────────────────────────┤
│ Findings tree    │ [Finding detail] [Activity]     │
│  (by check)      │                                 │
│                  │                                 │
└──────────────────┴─────────────────────────────────┘
```

Left: findings by check (grouping and sorting options). Right: Finding detail
and Activity tabs. Finding detail (right pane): severity, evidence, remediation,
OWASP and ATT&CK labels.

## Menus

- **File**: Profiles, Save current settings as profile, Open saved JSON report,
  Export all findings as Markdown, Export As, Push to, Settings.
- **Tools** include Payload Tester, Multi-target scan, Schedule recurring scan
  (Windows), trends and diff views, Saved sites, drop-in marketplace (sample entries whose links lead nowhere; do not use them), Demo mode,
  enable/disable checks and vuln DB status.
- **View**: Language (it changes only the title of the Tools menu), text-to-speech, theme (dark, light, high contrast).
- **Help**: Keyboard shortcuts, Tutorial, Setup wizard, Check for updates now,
  What's new, Defender warnings, About.

## Settings dialog

Settings (File menu): deep-throttle attempts and pacing, HTTP timeout,
webhook in Slack's message form (a plain Discord address expects another form), GitHub issues, enabled checks.

## Keyboard shortcuts

| Key | Action |
|-----|--------|
| Ctrl+R | Rescan current target |
| Ctrl+E | Expand all |
| Ctrl+L | Go to the URL box |
| Ctrl+F | Search findings |
| Ctrl+Q | Quit |
