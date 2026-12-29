# Weekly scans

WPSecScan can keep a list of sites and scan them on a schedule.

The schedule needs a pip install. It does not work with the Windows `.exe`. It
sends no email, no digest and no CVE alert: `wpsecscan digest send` and
`wpsecscan digest test` end with an error. What does not work in v2.9.1 is
listed under [known limits](https://wpsecscan.com/docs/#known-limits).

## Add sites

Add sites on the command line.

```
wpsecscan sites add https://site-a.com --weekly
wpsecscan sites add https://site-b.com --weekly --auth-user admin --auth-app-password "…"
wpsecscan sites list
wpsecscan sites remove https://site-a.com
```

The schedule scans only the sites added with `--weekly`. The list is kept in
`~/.wpsecscan/sites.json`.

`sites add` keeps saved passwords and tokens as plain text in that file. Only
Windows with `pywin32` seals them, and then all under one name: the last secret
you save replaces the others. So save only one. For Application Passwords see [auth](auth.md).

## Schedule

```
wpsecscan schedule install --time 03:00
```

This registers two tasks: a weekly scan on Monday at the time you give (03:00
without `--time`), and a daily CVE database refresh at 02:00.

| System | What is created |
|--------|-----------------|
| Windows | Task Scheduler tasks `WPSecScanWeekly` and `WPSecScanDbDaily` |
| macOS | `com.wpsecscan.weekly.plist` and `com.wpsecscan.db.plist` in `~/Library/LaunchAgents/` |
| Linux | `wpsecscan-weekly` and `wpsecscan-db` systemd user timers in `~/.config/systemd/user/` |

The refresh downloads the CVE feed, which replaces the built-in list of plugin
CVEs. Read the known limits before you rely on it.

Each scheduled run scans every weekly site with a default scan.
A default scan is not passive: besides page requests it sends wrong logins,
attack test strings such as a script tag, false host names to your home page,
POST requests such as fake payment notices, and write methods such as PUT and
DELETE. It also asks for about 100 files that should be secret, such as `.env`
and database backups, tries to connect to 24 service ports of the server, such
as SSH, databases and Redis, and asks outside services about your site.

Reports go to a `wpsecscan-reports` folder under the folder the task starts in,
and the task does not set that folder:

- **Windows**: the task starts in `C:\Windows\System32`, where a normal user may
  not write. The scan ends with an error and leaves no report.
- **macOS**: the job sets no folder either. We have not tried it.
- **Linux**: systemd starts user services in your home folder, so the reports are
  in `~/wpsecscan-reports`. The timers run only while you are logged in; on a server
  also run `loginctl enable-linger` once.

On Windows and macOS, make your own scheduled job instead: go to a folder of
yours, then run `wpsecscan sites scan` (pip install; the `.exe` cannot run it).

On every system, put a file named `.wpsecscan.toml` with this line in the folder
the job starts in (on Linux your home folder):

```
no_console = true
```

`sites scan` starts the scans without `--quiet`. In v2.9.1 the scan of a normal
WordPress site then stops before it writes a report ([first scan](first-scan.md#cli)).

To run the same scans now, from a folder with that file:

```
wpsecscan sites scan
```

To remove both tasks:

```
wpsecscan schedule uninstall
```

`schedule pause` and `schedule resume` only save a flag. The installed task
runs anyway.

## See the list

`wpsecscan sites list` prints each site. In the GUI, **Tools → Sites
dashboard...** shows a summary box. The last scan time, risk score and counts
are not recorded, so they stay at `never`, `?` and `0`.
