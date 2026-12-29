# WP companion plugin

`wpsecscan-companion` is a free, GPLv2+ WordPress plugin that exposes
token-protected REST endpoints for WPSecScan to pull diagnostics.

Without it, the scanner guesses plugin versions from asset URLs and
`readme.txt`. With it, the report can also get the server's own plugin list,
the core version, administrators without 2FA (only some plugins, such as Two-Factor and Solid Security, are recognised,
and only the first 500 accounts by login name are read; administrators who use Wordfence or WP 2FA are reported as having
no 2FA, and a site with the plugin Two-Factor is still told that no 2FA plugin is active)
and critical Site Health items, without the tests for outdated WordPress,
plugins, themes and PHP (they fail there).
Read [the token limit](#token-limit) first: with the default setting all of this
data is missing.

## Install

1. In a source checkout run `python scripts/build-wp-plugin.py` (Linux and
   macOS: `python3`). It writes
   `dist/wpsecscan-companion.zip`.
2. WP admin → Plugins → Add New → Upload Plugin → choose the .zip → Install Now → Activate.
3. The plugin adds a small admin page: **Settings → WPSecScan**.
4. Click **Generate one-time token**. Copy the token — it's shown once.

## Scan with the companion

```
wpsecscan https://yoursite.com --quiet --companion-token "pasted-token-here"
```

The plugin's admin page shows the command with `--target`. The scanner has no
such option; give the URL as above.

## Token limit

The token has 10 uses by default and expires 60 minutes after it is created.
WordPress runs the plugin's token check twice for each request, so 10 uses answer
only 5 requests. One scan asks for about 30, and `/wp-json/wpsecscan/v1/diagnostics`
is asked late, so with the default setting its data is missing.

The plugin setting **Max uses per token** takes 1 to 100; one full scan needs 60 or
more. A higher number also lets the token be used more often if it leaks. See also the
[known limits](https://wpsecscan.com/docs/#known-limits).

## Privacy + security model

- **Token**: 10 uses by default (1 to 100), expires 60 minutes after it is created
- **Transport**: HTTPS only. The plugin refuses non-TLS requests unless
  `WPSECSCAN_COMPANION_ALLOW_HTTP` is set
- **Read-only for your site**: the endpoints do not change your content or settings.
  They write only the token's use counter, the access log and a cache
- **Output**: `/diagnostics` returns no DB credentials, no AUTH_KEY salts and no
  user passwords. License keys are masked, but option values, log lines and
  user logins can contain sensitive data
- **Activity log**: the companion admin page logs diagnostics requests only

## What `/diagnostics` returns

| Section | Content |
|---------|---------|
| `core` | WP version, multisite flag, site and home URL, PHP and MySQL client versions, SSL, language |
| `plugins[]` | slug, version, active, file_hash_sha256 (main file), update_available |
| `themes[]` | slug, version, active, file_hash_sha256 (style.css), parent |
| `users[]` | login, email_hash, roles, last_login, 2fa_enabled |
| `cron[]` | hook, next_run, schedule |
| `auth_filters` | active `authenticate` / `wp_authenticate` filters |
| `site_health` | critical and recommended results of the direct Site Health tests, without those for outdated WordPress, plugins, themes and PHP (they fail there) |
| `config_constants` | sanitised wp-config constants (no secrets) |

See the plugin source at [wp-plugin/wpsecscan-companion](https://github.com/bryanflowers/wpsecscan/tree/main/wp-plugin) for the exact field list.

## Uninstall

Plugins → Installed → WPSecScan companion → Deactivate → Delete.
Deleting removes the token and log. The settings for enabled endpoints, max
uses and the access webhook remain.
