# Keyboard-only WPSecScan GUI walkthrough

Scanning, moving through findings and the shortcuts below work from the
keyboard; the per-finding actions need a right-click.

## Launching

Open a terminal and run `wpsecscan-gui`.

## First scan

1. The URL field has focus when the window opens.
2. Type the target URL.
3. Press `Enter` in the URL field, or `F5`, to start the scan.
4. The findings appear grouped by check. `Ctrl+E` opens all groups; `Ctrl+Down`
   and `Ctrl+Up` move from finding to finding and show its details.

## Snoozing a finding

The GUI has no snooze key. The `wpsecscan snooze` command lists, imports
(from a CSV file) and clears annotations.

## Exporting

1. `Ctrl+Shift+E` exports Markdown. CSV and SARIF have their own buttons above the
   findings; File > Export As has other formats, such as SPDX and CEF.
2. In the Markdown file dialog, `Tab` to the filename input. Type, `Enter`.

## Most-used shortcuts

| Shortcut | Action |
|----------|--------|
| `Ctrl+T` | Payload tester |
| `Ctrl+E` | Expand all findings |
| `Ctrl+R` | Re-run scan |
| `Alt+D` | "Diff w/ last": in v2.9.1 it compares the scan with itself and shows no difference; use `Ctrl+D` |
| `Ctrl+D` | Compare two snapshots |
| `Esc` | Close menu / cancel scan |

Help > Keyboard shortcuts lists others, such as `Ctrl+Down` for the next
finding.

## Colour and contrast

`wpsecscan https://example.com --no-color` turns colour off in the console.
There is no screen-reader mode. In the GUI choose
View > Theme: High Contrast (accessibility).

## Voice summary

```bash
pip install "wpsecscan[tts]"
wpsecscan audio-summary https://example.com --out summary.mp3
```

This writes a spoken summary of the last saved scan of that URL to an audio
file. The `tts` extra installs gTTS, which sends the summary text to Google to
make the audio.

## Reporting accessibility bugs

Open a bug report at <https://github.com/bryanflowers/wpsecscan/issues> and put
"accessibility" in the title.
