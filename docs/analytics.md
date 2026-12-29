# Usage analytics — local, opt-in, nothing uploaded

WPSecScan has a small opt-in module (`wpsecscan/analytics.py`) for local usage
logging. The module has the switches, but nothing in the program records any
event.

1. **Default off.** The switch is off until you turn it on.
2. **Local only.** No command uploads the log. The module has an upload function
   that nothing calls, and the project operates no analytics endpoint.

## Opting in

```bash
wpsecscan analytics enable
```

`enable` takes no destination argument. Or in the GUI:
`Tools → Usage analytics options...`

## Show and export

```bash
wpsecscan analytics show
wpsecscan analytics export ./my-events.jsonl
```

`show` and `export` report no events, because nothing records them.

## Anonymous ID

A random UUID stored at `~/.wpsecscan/analytics/anonymous_id.txt`. It is
made anew when it is first read in a new calendar quarter, and is not derived from
hostname, IP or username.

## Forget me

```bash
wpsecscan analytics forget
```

Deletes the local event logs (including rolled-over copies) and the
anonymous ID.

## Disabling

```bash
wpsecscan analytics disable
```

Turns the switch off. Existing local data is preserved; use `forget` to delete
it.

## Status

```bash
wpsecscan analytics status
```

Shows enabled / disabled, anonymous ID, event count and storage path.

## Source-code review

The module is [`wpsecscan/analytics.py`](../wpsecscan/analytics.py). Read it
and compare against this page; if they diverge, file an issue.
