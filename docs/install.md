# Install + uninstall

## Windows (binary — recommended)

1. Download `wpsecscan.exe` and `wpsecscan-gui.exe` from the [latest release](https://github.com/bryanflowers/wpsecscan/releases/latest). There is no installer; the two files are standalone.
2. Copy them into a folder, for example `C:\Tools\`. To run `wpsecscan` from any other folder, add that folder to your PATH; otherwise type the full path.
3. Optionally check them first: see [verify-release.md](verify-release.md).

### If Defender flags the file
The .exe is unsigned. Defender may flag it because of the web-shell names it
looks for. The repository ships a helper that adds an exclusion.
From a source checkout, run it in an admin PowerShell with the path of your
copy:

```
powershell -ExecutionPolicy Bypass -File scripts\add-defender-exclusion.ps1 -ExePath C:\Tools\wpsecscan.exe
```

It excludes the whole folder that holds the .exe (here `C:\Tools\`) from
Defender, and adds both programs as process exclusions. To undo it, remove all
three in Windows Security; the command that the script prints removes only the folder.

## Windows (pip)

```
pip install wpsecscan
wpsecscan --version
```

## macOS / Linux (pip)

```
python3 -m pip install --user wpsecscan
wpsecscan --version
```

Homebrew, Debian (from 12) and Ubuntu (from 23.04) refuse this. There, use
`pipx install wpsecscan` or a virtual environment (in one, leave out `--user`).

For the headless DOM-XSS check and your own headless templates (both run only with `--aggressive`; the templates also need
`wpsecscan[yaml]`):
```
python3 -m pip install --user "wpsecscan[browser]"     # Windows: python; in a virtual environment without --user
playwright install chromium
```

On Debian and Ubuntu, `playwright install --with-deps chromium` also installs the system
libraries that the browser needs. Where you use pipx, run
`pipx install --force --include-deps "wpsecscan[browser]"` first; it makes the
`playwright` command available.

## From source

```
git clone https://github.com/bryanflowers/wpsecscan
cd wpsecscan
pip install -e ".[all,test]"
pytest -q
```

`[all]` needs Python 3.10 to 3.14.

## Uninstall

If you used `wpsecscan schedule install`, run `wpsecscan schedule uninstall` first.

### Windows binaries
Delete `wpsecscan.exe` and `wpsecscan-gui.exe`. Remove `~/.wpsecscan/`
too if you want to drop config and history.

### pip
```
pip uninstall wpsecscan
rm -rf ~/.wpsecscan        # optional: removes config and history
# Windows PowerShell: Remove-Item -Recurse -Force $HOME\.wpsecscan
```
