# Authenticated scans (login as admin)

Without auth, WPSecScan sees only the public surface. With auth, the
`authenticated` check reads a little more: the REST user list with an
Application Password, or some wp-admin pages with the real password. It finds
little there today: see [what auth unlocks](#what-auth-unlocks).

## Quickest: WP Application Password

WordPress 5.6+ ships Application Passwords. Each tool can have its own
application password, which you can revoke on its own. It has the same rights
as the user, but WordPress accepts it only for the REST API and XML-RPC. So
this way reads the user list and nothing from wp-admin, even where the report
says that it inspected plugins, themes and updates.

Wordfence switches Application Passwords off by default. Allow them in its options
first (the option "Disable WordPress application passwords").

1. **In WP admin**: Users → Your profile → Application Passwords → "New
   application password" named `WPSecScan` → click Add.
2. **Copy the 24-character password shown once** (six groups of four).
3. **Run with the App Password**:

```
wpsecscan https://yoursite.com --quiet --auth-user admin --auth-app-password "aBcD EfGh IjKl MnOp QrSt UvWx"
```

A crash report in `~/.wpsecscan/logs/` holds the full command line, so also the
password typed there. To avoid that, leave `--auth-app-password` out and set the
environment variable `WPSECSCAN_AUTH_APP_PASSWORD`. That works for a scan, not for
`wpsecscan only` or `sites add`.

When done, revoke the App Password in WP admin (the scanner doesn't
need it again until the next scan).

## Login with the real password

```
wpsecscan https://yoursite.com --quiet --auth-user admin --auth-pass -
```

`-` makes the scanner ask for the password. Do not type it on the command line: if
the scanner crashes, its crash report holds the full command. `wpsecscan only` does not
ask: it takes `-` as the password.

Logs in through the login page (including common renamed paths), uses the
cookie inside the `authenticated` check only, and keeps it in memory.

## With 2FA

Use an Application Password: it needs no code. `--auth-totp 123456` sends a code
after the password, but without the other fields of a 2FA plugin's form. It does not
work with the plugin Two-Factor, and we have not seen it work with Wordfence.

If the login fails, the report says so.

## What auth unlocks

Only with an Application Password:

- **Users** (`/wp-json/wp/v2/users?context=edit`): up to 100 users from the REST
  API. If more than one is an administrator, the report lists up to 10 of them
  with their e-mail addresses.
  It also reports how many users have no `last_login` field. WordPress itself never
  sets one, so on most sites that is all of them.

Only with the real password (WordPress gives this login no REST user list):

- **Administrators** (`/wp-admin/users.php`): if there is more than one, and
  wp-admin is in English, lists their names.
- **Options** (`/wp-admin/options.php`): reports when new users become
  administrators by default.
- **Themes** (`/wp-admin/themes.php`): the count of inactive themes is too high,
  because it also counts the page's own templates.
- **Plugins, updates and Site Health**: the scanner opens these pages, but its
  search patterns do not match WordPress 6.8, so it reports nothing from them.
  Read those pages yourself, or use the companion plugin below.

## For plugin and Site Health data: the [WP companion plugin](wp-plugin.md)

The companion plugin lets the scanner read plugin, user and Site Health data
directly over HTTPS with a short-lived token (60 minutes; its
default limit of 10 uses answers 5 requests). Pass the token with `--companion-token`. The other checks still run.

One scan asks for about 30 requests, so with the default limit most companion
data is not read. Set the limit to 60 or more (up to 100) under Settings →
WPSecScan.
