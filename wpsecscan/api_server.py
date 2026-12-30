"""M34 HTTP API server (stdlib-only).

Tiny embedded HTTP server for triggering scans + fetching past reports
from other tooling (CI, dashboards, chatbots). Uses `http.server` so
there's no FastAPI/uvicorn dependency.

Endpoints:
  GET  /healthz                                  -> {"ok": true}
  GET  /history?url=<url>                        -> list of {scanned_at, risk_score, snapshot}
  POST /scan {"target":"...", "aggressive":bool, "owned":bool}
                                                 -> kicks off a scan in the background;
                                                    response carries "consent":
                                                    granted|downgraded|n/a (v2.9.0 W0b)
  GET  /scan/<task_id>                           -> {"status":"running|done", "report":{...}}
  GET  /reports/<filename>                       -> serves a saved JSON snapshot
  GET  /openapi.json                             -> minimal OpenAPI 3 doc

Auth: bearer token from --api-token (or env WPSECSCAN_API_TOKEN). If unset,
the server refuses to start (no anonymous remote scans).

Target allowlist (v2.9.0 W0b): env WPSECSCAN_API_ALLOWED_TARGETS, a
comma-separated host list (`example.com` exact, `*.example.com` subdomains,
`*` everything). When set and non-empty, POST /scan for any other host is
refused with HTTP 403 before a scan starts. When unset any target is accepted.
A target that is not a plain http or https address is refused with HTTP 400.

Aggressive consent (v2.9.0 W0b): `"aggressive": true` only runs aggressive
checks when ownership consent resolves (body `"owned": true`, or the
WPSECSCAN_OWNED_TARGETS env / owned-targets file, see `consent.py`);
otherwise `scanner.scan` downgrades the scan to passive. `"owned": true` is
client self-attestation and is honoured only while WPSECSCAN_API_ALLOWED_TARGETS
is set; with no allowlist it is ignored and only the env / file consent counts.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import os
import threading
import time
import uuid
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

# B2: cap the in-memory task store to avoid unbounded growth from long-running
# servers. When the cap is reached we evict the oldest finished task.
_TASKS_MAX = 1000


_TASKS: OrderedDict[str, dict] = OrderedDict()
_TASKS_LOCK = threading.Lock()

# B20 (v2.8.0) — cap concurrent in-flight scans. Pre-fix code spawned
# an unbounded thread per POST /scan; 1000 concurrent requests gave
# 1000 live threads each with its own asyncio loop, exhausting the
# host's memory and file descriptors. Operators who need more
# concurrency raise the cap via $WPSECSCAN_API_MAX_CONCURRENT.
import os as _os_for_api

_API_MAX_CONCURRENT = max(1, int(_os_for_api.environ.get(
    "WPSECSCAN_API_MAX_CONCURRENT", "8") or "8"))
_SCAN_SLOTS = threading.Semaphore(_API_MAX_CONCURRENT)


def _try_acquire_scan_slot() -> bool:
    """Non-blocking acquire so we can return HTTP 429 immediately
    when the in-flight scan cap is reached, instead of queueing or
    spawning a thread that will block on the semaphore."""
    return _SCAN_SLOTS.acquire(blocking=False)


def _release_scan_slot() -> None:
    try:
        _SCAN_SLOTS.release()
    except ValueError:
        pass


def _put_task(task_id: str, entry: dict) -> None:
    """Insert/update a task with LRU eviction (B2)."""
    with _TASKS_LOCK:
        if task_id in _TASKS:
            _TASKS.move_to_end(task_id)
        _TASKS[task_id] = entry
        while len(_TASKS) > _TASKS_MAX:
            _TASKS.popitem(last=False)


def _reports_dir() -> Path:
    from . import history as _h
    return Path(_h._home()) / "reports"


def _history_for(url: str) -> list[dict]:
    import glob as _glob

    from . import history as _h
    safe = _h._safe_filename(url)
    out = []
    d = _reports_dir()
    if not d.exists():
        return []
    # v2.8.3 H2 — the v2.8.2 `*{safe}*.json` glob with a leading `*`
    # matched adjacent files whose filename merely contained the
    # safe-filename of the target. An attacker who can write to the
    # reports dir could poison `/history` results by dropping a file
    # like `malicious-{safe}-evil.json`. Use the same prefix-anchored
    # pattern (with shell-escaped safe-filename) that
    # `history.snapshot_history` uses.
    for p in sorted(d.glob(f"{_glob.escape(safe)}-*.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        out.append({
            "scanned_at": data.get("scanned_at", p.stem),
            "risk_score": int(data.get("risk_score", 0)),
            "snapshot": p.name,
        })
    return out


ENV_ALLOWED_TARGETS = "WPSECSCAN_API_ALLOWED_TARGETS"


def _allowed_targets() -> list[str] | None:
    """Normalised allowlist entries from $WPSECSCAN_API_ALLOWED_TARGETS.

    None = not configured (env unset/blank -> any target is accepted).
    A configured value with no usable entry yields [] (nothing is allowed).
    """
    raw = (os.environ.get(ENV_ALLOWED_TARGETS) or "").strip()
    if not raw:
        return None
    from . import consent as _consent
    entries = (_consent._norm_entry(t) for t in raw.split(","))
    return [e for e in entries if e]


def _target_allowed(target: str) -> bool:
    """True when `target` passes the server-side allowlist (or none is set)."""
    entries = _allowed_targets()
    if entries is None:
        return True
    from . import consent as _consent
    host = _consent.host_of(target)
    return any(e == "*" or _consent._entry_matches(e, host) for e in entries)


def _run_scan_in_background(task_id: str, target: str, aggressive: bool,
                            consent: bool | None = None) -> None:
    """Run the scan in a fresh asyncio loop on a worker thread."""
    from . import scanner

    async def _go():
        return await scanner.scan(target=target, aggressive=aggressive, consent=consent)

    try:
        report = asyncio.run(_go())
        with _TASKS_LOCK:
            entry = _TASKS.get(task_id)
            if entry is not None:
                entry["status"] = "done"
                entry["report"] = report.to_dict()
                entry["finished_at"] = time.time()
                _TASKS.move_to_end(task_id)
    except Exception as e:  # noqa: BLE001
        with _TASKS_LOCK:
            entry = _TASKS.get(task_id)
            if entry is not None:
                entry["status"] = "error"
                entry["error"] = str(e)
                entry["finished_at"] = time.time()
                _TASKS.move_to_end(task_id)


def _make_handler(token: str):
    expected = f"Bearer {token}"

    class Handler(BaseHTTPRequestHandler):
        def _auth_ok(self) -> bool:
            # B1: constant-time comparison guards against token-recovery via
            # response-timing analysis.
            hdr = self.headers.get("Authorization", "")
            return hmac.compare_digest(hdr, expected)

        def _send_json(self, status: int, payload) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            u = urlparse(self.path)
            if u.path == "/healthz":
                # B21 (v2.8.0) — was: unconditionally `{"ok": true}`,
                # which load balancers used as the single
                # liveness+readiness gate. That routed traffic to
                # instances that were saturated (scan slots full),
                # losing reports. Now: distinguish liveness (the
                # process is alive — always true if we can serve
                # this request) from readiness (we have free scan
                # capacity AND the reports dir is writable).
                ready = True
                reasons: list[str] = []
                # Scan-capacity check (B20 semaphore).
                if _SCAN_SLOTS._value <= 0:  # type: ignore[attr-defined]
                    ready = False
                    reasons.append("scan_capacity_exhausted")
                # Reports dir writable.
                try:
                    _reports_dir().mkdir(parents=True, exist_ok=True)
                except OSError as e:
                    ready = False
                    reasons.append(f"reports_dir_not_writable:{type(e).__name__}")
                self._send_json(200 if ready else 503, {
                    "ok": True,  # liveness — always true if we got here
                    "ready": ready,
                    "scan_slots_free": _SCAN_SLOTS._value,  # type: ignore[attr-defined]
                    "scan_slots_total": _API_MAX_CONCURRENT,
                    "in_flight_tasks": sum(1 for v in _TASKS.values()
                                              if v.get("status") == "running"),
                    "not_ready_reasons": reasons,
                })
                return
            if u.path == "/readyz":
                # K8s convention: separate /readyz endpoint that returns
                # 200-or-503 by readiness alone (without the liveness
                # "ok": true noise).
                ready = _SCAN_SLOTS._value > 0  # type: ignore[attr-defined]
                self._send_json(200 if ready else 503, {"ready": ready})
                return
            if not self._auth_ok():
                self._send_json(401, {"error": "unauthorized"})
                return
            if u.path == "/openapi.json":
                self._send_json(200, _openapi_doc())
                return
            if u.path == "/history":
                qs = parse_qs(u.query)
                url = (qs.get("url") or [""])[0]
                if not url:
                    self._send_json(400, {"error": "missing url"})
                    return
                self._send_json(200, {"history": _history_for(url)})
                return
            if u.path.startswith("/scan/"):
                task_id = u.path.split("/", 2)[-1]
                with _TASKS_LOCK:
                    task = _TASKS.get(task_id)
                if not task:
                    self._send_json(404, {"error": "no such task"})
                    return
                self._send_json(200, task)
                return
            if u.path.startswith("/reports/"):
                name = u.path.rsplit("/", 1)[-1]
                # B3: reject path traversal on BOTH separators; also reject any
                # name that doesn't survive a Path normalisation round-trip
                # (catches `\` on Windows, `%2F` urlencoded slashes, NUL bytes, ...).
                if (".." in name or "/" in name or "\\" in name
                        or "\x00" in name or name != Path(name).name):
                    self._send_json(404, {"error": "no such report"})
                    return
                p = _reports_dir() / name
                if not p.exists():
                    self._send_json(404, {"error": "no such report"})
                    return
                try:
                    body = p.read_bytes()
                except OSError:
                    self._send_json(500, {"error": "read failed"})
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            u = urlparse(self.path)
            if not self._auth_ok():
                self._send_json(401, {"error": "unauthorized"})
                return
            if u.path == "/scan":
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                    body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                except (ValueError, OSError):
                    self._send_json(400, {"error": "invalid json body"})
                    return
                target = body.get("target", "")
                if not target or not isinstance(target, str):
                    self._send_json(400, {"error": "missing target"})
                    return
                # The list, the consent and the scan all get this one address.
                from . import consent as _consent
                try:
                    target = _consent.normalise_target(target)
                except ValueError as e:
                    self._send_json(400, {"error": f"invalid target: {e}"})
                    return
                # v2.9.0 W0b — server-side target allowlist, checked before a
                # scan slot is taken or any scan starts.
                if not _target_allowed(target):
                    self._send_json(403, {
                        "error": "target not in WPSECSCAN_API_ALLOWED_TARGETS"})
                    return
                aggressive = bool(body.get("aggressive"))
                # v2.9.0 W0b — ownership consent. Only a literal JSON `true`
                # in "owned" grants consent explicitly; otherwise None lets
                # the env / owned-targets file decide inside scanner.scan().
                # `owned` is client self-attestation, so it is honoured only
                # when the operator configured an allowlist; with none set it
                # is ignored and only server-side consent (WPSECSCAN_OWNED_TARGETS
                # / owned-targets file) can unlock aggressive mode.
                consent = (True if body.get("owned") is True
                           and _allowed_targets() is not None else None)
                if not aggressive:
                    consent_state = "n/a"
                elif _consent.has_consent(target, explicit=consent):
                    consent_state = "granted"
                else:
                    consent_state = "downgraded"
                # B20 (v2.8.0) — concurrent-scan cap. Without this an
                # attacker (or naive load-test) POSTing 1000 /scan
                # requests spawned 1000 threads each with its own
                # asyncio loop, exhausting host resources. Acquire
                # non-blocking so we can return HTTP 429 immediately
                # if the cap is reached.
                if not _try_acquire_scan_slot():
                    self._send_json(429, {
                        "error": "scan capacity exhausted",
                        "in_flight": _API_MAX_CONCURRENT,
                        "retry_after_s": 30,
                    })
                    return
                task_id = uuid.uuid4().hex[:12]
                _put_task(task_id, {"status": "running", "target": target,
                                     "started_at": time.time()})

                def _scan_wrapper():
                    try:
                        _run_scan_in_background(task_id, target, aggressive, consent)
                    finally:
                        _release_scan_slot()
                t = threading.Thread(target=_scan_wrapper, daemon=True)
                t.start()
                self._send_json(202, {"task_id": task_id, "status": "running",
                                      "consent": consent_state})
                return
            self._send_json(404, {"error": "not found"})

        def log_message(self, format, *args):
            # Quiet the default access log; users can wrap with their own.
            pass

    return Handler


def _openapi_doc() -> dict:
    return {
        "openapi": "3.0.0",
        "info": {"title": "WPSecScan API", "version": "1.0"},
        "paths": {
            "/healthz":            {"get":  {"summary": "Health check (no auth)", "responses": {"200": {"description": "ok"}}}},
            "/history":            {"get":  {"summary": "List saved snapshots for a URL",
                                              "parameters": [{"name": "url", "in": "query", "required": True, "schema": {"type": "string"}}],
                                              "responses": {"200": {"description": "history list"}}}},
            "/scan":               {"post": {"summary": "Trigger a scan (returns task_id)",
                                              "requestBody": {"required": True, "content": {"application/json": {"schema": {"type": "object",
                                                "properties": {"target": {"type": "string"}, "aggressive": {"type": "boolean"}, "owned": {"type": "boolean"}}, "required": ["target"]}}}}}},
            "/scan/{task_id}":     {"get":  {"summary": "Fetch scan status / result"}},
            "/reports/{filename}": {"get":  {"summary": "Fetch a saved snapshot"}},
        },
    }


def serve(host: str = "127.0.0.1", port: int = 8765, *, token: str | None = None) -> None:
    """Run the API server. Blocks until Ctrl+C."""
    token = token or os.environ.get("WPSECSCAN_API_TOKEN", "")
    if not token:
        raise SystemExit(
            "API server requires --api-token <secret> or WPSECSCAN_API_TOKEN; "
            "refusing to start anonymous."
        )
    if len(token) < 16:
        raise SystemExit(
            "API token must be at least 16 characters (use `python -c \"import secrets; "
            "print(secrets.token_urlsafe(32))\"` to generate)."
        )
    server = ThreadingHTTPServer((host, port), _make_handler(token))
    if host in ("0.0.0.0", "::", "*"):
        print(f"⚠  WPSecScan API on {host}:{port} — listening on EVERY interface. "
              "The token is the only thing between attackers and your scan history. "
              "Prefer 127.0.0.1 + an SSH tunnel.")
    if _allowed_targets() is None:
        print(f"⚠  no target allowlist configured ({ENV_ALLOWED_TARGETS} unset) — "
              "any authenticated client can scan any host, and a request's "
              "\"owned\": true is ignored, so aggressive requests run passive unless "
              "WPSECSCAN_OWNED_TARGETS / `wpsecscan owned add` grants consent. Set it "
              "to a comma-separated host list (e.g. example.com,*.example.org).")
    print(f"WPSecScan API listening on http://{host}:{port}")
    # C11 (v2.7.2) — was `{token[:6]}***`, which echoed 37.5% of a
    # 16-char token to stdout (often logged or screen-captured).
    print(f"Auth: Authorization: Bearer <set, {len(token)} chars>")
    # B5 (v2.8.0) — install SIGTERM (+ SIGHUP where available) handler.
    # `docker stop` and systemd both send SIGTERM by default; without
    # this, the API server was killed mid-request, leaking in-flight
    # report writes. SIGHUP is the conventional reload/log-rotate
    # signal — for now we just treat it the same as SIGTERM (clean
    # shutdown); future work could re-load config without exit.
    import signal as _signal

    def _on_term(*_a):
        print("\nAPI server stopping (signal).")
        # server.shutdown() must run from a non-serving thread; call
        # it via Thread to avoid deadlock with serve_forever's loop.
        import threading as _th
        _th.Thread(target=server.shutdown, daemon=True).start()

    for _sig in (_signal.SIGTERM, _signal.SIGHUP) if hasattr(_signal, "SIGHUP") else (_signal.SIGTERM,):
        try:
            _signal.signal(_sig, _on_term)
        except (OSError, ValueError):
            pass  # not in main thread; can't install signal handler
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nAPI server stopping.")
        server.shutdown()
