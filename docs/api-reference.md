# WPSecScan API server reference

Reference for the built-in HTTP API server.
[openapi/wpsecscan-api.yaml](../openapi/wpsecscan-api.yaml) describes a planned
API, not this server.

## Embedded API server (`wpsecscan --api-server HOST:PORT`)

The stdlib HTTP server is started with `--api-server`. It takes a token from
`--api-token` or `WPSECSCAN_API_TOKEN`, and refuses to start without a token of
at least 16 characters. It exposes:

| Endpoint | Purpose |
|----------|---------|
| `GET /healthz` | Liveness and readiness fields, 200 or 503, no token |
| `GET /readyz` | `{"ready": ...}`, 200 or 503, no token |
| `GET /history?url=<url>` | Past scans of that host saved by the command line, the GUI or the mobile API; scans started with `POST /scan` are not saved |
| `POST /scan` | Start a scan in the background |
| `GET /scan/<task_id>` | Status and, when done, the report |
| `GET /reports/<filename>` | A saved JSON snapshot |
| `GET /openapi.json` | Short list of the routes in the style of OpenAPI 3; not a valid OpenAPI document |

All endpoints except `/healthz` and `/readyz` need the header
`Authorization: Bearer <token>`.

`POST /scan` request body:

```json
{ "target": "https://example.com", "aggressive": false, "owned": false }
```

- `owned` (boolean): `true` counts as consent only when
  `WPSECSCAN_API_ALLOWED_TARGETS` is set. Otherwise it is ignored.
- Aggressive checks run only when consent resolves, from `owned: true`, the
  `WPSECSCAN_OWNED_TARGETS` environment variable, or the owned-targets file
  (`wpsecscan owned add <host>`). Otherwise the aggressive checks are not run.
  They are also dropped when the response headers show Cloudflare or Sucuri, or a
  `Server` header names Akamai, unless the server runs with
  `WPSECSCAN_OVERRIDE_WAF_DERATE=1`. The answer still says `granted` then.
- The `202` response is `{"task_id": "...", "status": "running", "consent": "..."}`
  where `consent` is `granted`, `downgraded` (aggressive was requested without
  consent, so the aggressive checks are not run) or `n/a` (not aggressive).
- Target allowlist: when `WPSECSCAN_API_ALLOWED_TARGETS` is set (comma-separated
  hosts; `example.com` exact, `*.example.com` for subdomains, `*` for all),
  `POST /scan` for another host normally returns `403`. Do not rely on it: in v2.9.1
  whoever has the token can get around the list, and around the consent. Give the token
  only to people who may scan any site. When the list is unset, any target is accepted.
- `429` when the concurrent-scan cap is reached.

The server implements only the endpoints in the table. There is no role-based
access control, quota or multi-tenant mode in the tool.
`wpsecscan sso configure` saves settings, but nothing uses them: there is no SSO
login.

## Errors

Errors from these endpoints return a JSON object with an `error` text:

```json
{ "error": "no such task" }
```
