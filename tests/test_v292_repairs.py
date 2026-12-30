"""v2.9.2 — the three repairs of this release.

1. Text from a site or a check never reaches the terminal as `rich` markup, and
   the report files are written before anything is shown.
2. A proxy address without http://, https:// or socks5:// stops the run; it is
   never dropped in favour of a direct connection.
3. The REST API's target list, the ownership consent and the scan all judge one
   and the same address.

Offline: the only server used here is a small one on 127.0.0.1.
"""
from __future__ import annotations

import ast
import asyncio
import io
import json
import re
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
from rich.console import Console

import wpsecscan.__main__ as cli
from wpsecscan import activity, api_server, consent, scanner
from wpsecscan.http import Client
from wpsecscan.models import CheckResult, Finding, ScanReport
from wpsecscan.reporters import console as console_reporter

from .test_v290_api_consent import _post_scan, _wait_idle, recorder  # noqa: F401 — fixture

# Text a site can put into a finding. Every entry must be shown as it is.
AWKWARD = [
    "[/wp-login.php] wordpress_test_cookie: missing SameSite",
    "[/]",
    "[vc_row]text[/vc_row]",
    "[bold]not bold[/bold]",
    "[link=https://x.test]a[/link]",
    "[/unclosed",
    "ends with a backslash \\",
    "\\[/escaped]",
    ":lock: and :key:",
]


@pytest.fixture(autouse=True)
def _sandbox(monkeypatch, tmp_path):
    home = tmp_path / "home"
    monkeypatch.setenv("WPSECSCAN_HOME", str(home))
    monkeypatch.setenv("WPSECSCAN_NO_LIVE", "1")
    monkeypatch.setenv("WPSECSCAN_ALLOW_ANY_OUT", "1")
    for name in ("WPSECSCAN_OWNED_TARGETS", "WPSECSCAN_API_ALLOWED_TARGETS",
                 "WPSECSCAN_PROXY_URL", "WPSECSCAN_PROXY_AUTH", "HTTP_PROXY",
                 "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    # No test here runs the real check list: a scan that starts by mistake sends nothing.
    monkeypatch.setattr(scanner, "select_checks", lambda *_a, **_k: [])
    monkeypatch.setenv("WPSECSCAN_OVERRIDE_WAF_DERATE", "1")
    monkeypatch.setenv("COLUMNS", "300")


def _report(*, title="title", evidence="evidence", remediation="fix", error=None,
            check_name="Cookies", target="https://example.com") -> ScanReport:
    finding = Finding(severity="low", title=title, evidence=evidence,
                      remediation=remediation, url=target)
    return ScanReport(
        target=target, scanned_at="2026-12-30T00:00:00+00:00", duration_ms=1,
        results=[CheckResult(check_id="cookies", check_name=check_name,
                             findings=[] if error else [finding], error=error, duration_ms=1)],
    )


def _shown(report: ScanReport) -> str:
    out = io.StringIO()
    console_reporter.render(report, Console(file=out, width=400, no_color=True))
    return out.getvalue()


# ---------------------------------------------------------------------------
# 1a. terminal output: text is text
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("field", ["title", "evidence", "remediation", "error", "check_name", "target"])
@pytest.mark.parametrize("text", AWKWARD)
def test_terminal_shows_site_text_as_it_is(field, text):
    assert text in _shown(_report(**{field: text}))


def test_terminal_shows_the_fix_of_a_finding_without_evidence():
    out = _shown(_report(evidence=None, remediation="[/x] do this"))
    assert "Fix: [/x] do this" in out and "None" not in out.split("Exploit playbook")[0]


def test_terminal_no_findings_line_shows_the_name_as_it_is():
    report = _report(check_name="[/x] name")
    report.results[0].findings = []
    assert "[/x] name" in _shown(report)


def test_terminal_text_split_over_two_fields_is_not_markup():
    # "[/a" in one field and "]" in the next must not join into a tag.
    out = _shown(_report(evidence="start [/a", remediation="b] end", title="t [/c"))
    assert "start [/a" in out and "b] end" in out and "t [/c" in out


def test_terminal_playbook_lines_are_text(monkeypatch):
    monkeypatch.setattr(console_reporter._playbook, "get_playbook", lambda _cid: {"x": 1})
    monkeypatch.setattr(console_reporter._playbook, "substitute", lambda pb, _t: pb)
    monkeypatch.setattr(console_reporter._playbook, "ordered_buckets", lambda _pb: [
        ("how_an_attacker_uses_this", "How", "[/how] text"),
        ("tools", "Tools", ["run [/tool", "] next [vc_row]"]),
        ("references", "References", ["https://x.test/[/ref]"]),
    ])
    out = _shown(_report())
    for text in ("[/how] text", "run [/tool", "] next [vc_row]", "https://x.test/[/ref]"):
        assert text in out


def test_terminal_what_ran_panel_is_text():
    activity.emit("reporter", "wrote [/tmp/report] [vc_row]")
    out = _shown(_report())
    assert "What ran" in out and "wrote [/tmp/report] [vc_row]" in out


@pytest.mark.parametrize("text", AWKWARD)
def test_live_dashboard_shows_site_text(text):
    from wpsecscan.console_live import LiveDashboard
    out = io.StringIO()
    console = Console(file=out, width=300, height=40, no_color=True, force_terminal=True)
    dash = LiveDashboard(console, "https://example.com/" + text, 1)
    done = dash.on_progress_callback()
    done("start", "cookies", text, None)
    done("done", "cookies", text, _report(title=text).results[0])
    dash._on_activity({"category": "reporter", "message": text})
    console.print(dash._build_layout())
    assert out.getvalue().count(text) >= 3


def _markup_calls(tree: ast.AST):
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in {"print", "rule"}
                and isinstance(node.func.value, ast.Name) and node.func.value.id == "console"):
            yield node


def test_every_value_in_a_console_print_is_escaped():
    """Guard: in __main__ a value inside console markup goes through _esc().

    len(...), numbers with a format and the names below are numbers or fixed
    words of the program; everything else can hold text from outside.
    """
    harmless = {
        "n", "n_snoozed", "n_flagged", "n_scored", "n_overrides", "n_rules", "n_suppressed",
        "site_concurrency", "i", "interval", "exit_on_new", "total", "score", "ts",
        "ok - skipped", "skipped", "len(results) - ok", "label", "system",
        "'set' if webhook else 'none'", "_eta.format_eta(per)", "_eta.format_eta(total_s)",
        "_eta.format_eta(int(remaining))", "it['progress_pct']",
    }
    source = Path(cli.__file__).read_text(encoding="utf-8")
    bad = []
    for call in _markup_calls(ast.parse(source)):
        for value in (v for arg in call.args for v in ast.walk(arg) if isinstance(v, ast.FormattedValue)):
            text = ast.unparse(value.value)
            if text in harmless or re.match(r"(_esc|len)\(", text) or re.fullmatch(r"len\(.*\) - \d+", text):
                continue
            bad.append(f"line {call.lineno}: {{{text}}}")
        for text in (v for arg in call.args for v in ast.walk(arg) if isinstance(v, ast.JoinedStr)):
            for before, value in zip(text.values, text.values[1:], strict=False):
                # "[" + value + "]" can form a tag even when the value alone is escaped.
                if (isinstance(value, ast.FormattedValue) and isinstance(before, ast.Constant)
                        and before.value.endswith("[") and ast.unparse(value.value) != "ts"):
                    bad.append(f"line {call.lineno}: [{{{ast.unparse(value.value)}}}")
        for arg in call.args:
            if not isinstance(arg, (ast.Constant, ast.JoinedStr, ast.Starred)):  # *args: _Later.replay
                bad.append(f"line {call.lineno}: {ast.unparse(arg)[:60]}")
    assert bad == []


# ---------------------------------------------------------------------------
# 1b. the whole command: report files first, terminal second
# ---------------------------------------------------------------------------


def _run_cli(monkeypatch, *argv: str, reports: list[ScanReport] | None = None) -> int:
    """Run main() to its exit code; `scan` hands out `reports` instead of scanning."""
    queue = list(reports or [])

    async def _fake_scan(target, **_kw):
        report = queue.pop(0)
        report.target = target
        return report

    if reports is not None:
        monkeypatch.setattr(cli, "scan", _fake_scan)
    monkeypatch.setattr("sys.argv", ["wpsecscan", *argv, "--no-update-check"])
    with pytest.raises(SystemExit) as e:
        cli.main()
    return e.value.code


COOKIE_LINE = "  [/wp-login.php] wordpress_test_cookie: missing SameSite"


def test_command_writes_reports_and_shows_the_finding(monkeypatch, tmp_path, capsys):
    out = tmp_path / "reports"
    code = _run_cli(monkeypatch, "https://example.com", "--out", str(out),
                    reports=[_report(evidence=COOKIE_LINE)])
    shown = capsys.readouterr()
    assert "FATAL" not in shown.err
    assert code == 0
    assert "[/wp-login.php]" in shown.out
    assert len(list(out.glob("*.html"))) == 1
    data = json.loads(next(out.glob("*.json")).read_text(encoding="utf-8"))
    assert "[/wp-login.php]" in json.dumps(data)


def test_command_goes_on_with_the_rest_of_the_list(monkeypatch, tmp_path, capsys):
    (tmp_path / "sites.txt").write_text("https://one.test\nhttps://two.test\n", encoding="utf-8")
    out = tmp_path / "reports"
    code = _run_cli(monkeypatch, "--file", str(tmp_path / "sites.txt"), "--out", str(out), "--json-only",
                    reports=[_report(evidence=COOKIE_LINE), _report(evidence="[/]")])
    assert "FATAL" not in capsys.readouterr().err
    assert code == 0
    assert sorted(p.name.split("-")[1] for p in out.glob("*.json")) == ["one.test", "two.test"]


def test_reports_exist_even_when_the_terminal_output_fails(monkeypatch, tmp_path, capsys):
    def _boom(*_a, **_k):
        raise RuntimeError("terminal broke")

    monkeypatch.setattr(console_reporter, "render", _boom)
    out = tmp_path / "reports"
    code = _run_cli(monkeypatch, "https://example.com", "--out", str(out), "--csv", "--sarif", "--md",
                    reports=[_report()])
    assert code == 1
    assert "terminal broke" in capsys.readouterr().err
    assert {p.suffix for p in out.iterdir()} == {".html", ".json", ".csv", ".sarif", ".md"}


def test_findings_are_shown_even_when_a_report_cannot_be_written(monkeypatch, tmp_path, capsys):
    def _boom(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(cli.csv_reporter, "write", _boom)
    out = tmp_path / "reports"
    code = _run_cli(monkeypatch, "https://example.com", "--out", str(out), "--csv",
                    reports=[_report(title="a finding title")])
    shown = capsys.readouterr()
    assert code == 1 and "disk full" in shown.err
    assert "a finding title" in shown.out and "HTML report" in shown.out


def test_file_lines_come_after_the_findings(monkeypatch, tmp_path, capsys):
    _run_cli(monkeypatch, "https://example.com", "--out", str(tmp_path / "r"),
             reports=[_report(title="a finding title")])
    shown = capsys.readouterr().out
    assert shown.index("a finding title") < shown.index("HTML report") < shown.index("JSON report")


def test_folder_name_in_square_brackets_is_shown(monkeypatch, tmp_path, capsys):
    out = tmp_path / "[client]"
    _run_cli(monkeypatch, "https://example.com", "--out", str(out), reports=[_report()])
    assert "[client]" in capsys.readouterr().out.replace("\n", "")


def test_diff_and_query_show_titles_as_they_are(monkeypatch, tmp_path, capsys):
    base = tmp_path / "base.json"
    old = _report(title="old [/gone] [vc_row]")
    base.write_text(json.dumps(old.to_dict()), encoding="utf-8")
    code = _run_cli(monkeypatch, "https://example.com", "--out", str(tmp_path / "r"),
                    "--diff-against", str(base), "--query", "severity=low",
                    reports=[_report(title="new [/here] [vc_row]")])
    shown = capsys.readouterr()
    assert code == 0 and "FATAL" not in shown.err
    tail = shown.out[shown.out.index("DIFF vs baseline"):]
    assert "new [/here] [vc_row]" in tail and "old [/gone] [vc_row]" in tail
    assert "new [/here] [vc_row]" in tail[tail.index("QUERY"):]


def test_watch_shows_titles_as_they_are(monkeypatch, capsys):
    async def _fake_scan(target, **_kw):
        report = _report(title="hit [/wp-login.php] [vc_row]", target=target)
        report.results[0].findings[0].severity = "high"
        return report

    monkeypatch.setattr(scanner, "scan", _fake_scan)
    # `watch` imports a module that does not exist (a known limit): stand in for it.
    monkeypatch.setitem(sys.modules, "wpsecscan.json_io", types.ModuleType("wpsecscan.json_io"))
    from wpsecscan import history
    empty = Path("empty.json")
    empty.write_text('{"results": []}', encoding="utf-8")
    monkeypatch.setattr(history, "snapshot_history", lambda _t: [empty, empty])
    with pytest.raises(SystemExit) as e:
        cli._cmd_watch(["https://example.com", "--exit-on-new"])
    assert e.value.code == 3
    assert "hit [/wp-login.php] [vc_row]" in capsys.readouterr().out


def test_ssh_audit_writes_reports_before_it_shows_them(monkeypatch, tmp_path):
    monkeypatch.setattr(cli.sshaudit, "audit", lambda _dest: _report())
    out = tmp_path / "ssh"
    seen: list[int] = []
    monkeypatch.setattr(console_reporter, "render", lambda *_a: seen.append(len(list(out.iterdir()))))
    monkeypatch.setattr("sys.argv", ["wpsecscan", "--ssh-audit", "u@h", "--out", str(out)])
    with pytest.raises(SystemExit):
        cli.main()
    assert seen == [2]


@pytest.mark.parametrize("why", ["folder", "disk"])
def test_ssh_audit_shows_the_findings_when_a_file_cannot_be_written(monkeypatch, tmp_path, capsys, why):
    monkeypatch.setattr(cli.sshaudit, "audit", lambda _dest: _report(title="[/x] finding"))

    def _refuse(*_a):
        raise SystemExit("outside") if why == "folder" else OSError(28, "disk full")

    if why == "folder":
        monkeypatch.setattr(cli, "_outdir", _refuse)
    else:
        monkeypatch.setattr(cli.html_reporter, "write", _refuse)
    monkeypatch.setattr("sys.argv", ["wpsecscan", "--ssh-audit", "u@h", "--out", str(tmp_path / "s")])
    with pytest.raises((SystemExit, OSError), match="outside|disk full"):
        cli.main()
    assert "[/x] finding" in capsys.readouterr().out


class _LoginPage(BaseHTTPRequestHandler):
    """The two answers of a normal WordPress that matter here."""

    def log_message(self, *_a):
        pass

    def do_GET(self):
        body = b"<html><title>Log In</title></html>"
        self.send_response(200)
        if self.path.startswith("/wp-login.php"):
            self.send_header("Set-Cookie", "wordpress_test_cookie=WP%20Cookie%20check; path=/; HttpOnly")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def wordpress():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LoginPage)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def test_command_against_a_wordpress_login_page(monkeypatch, tmp_path, capsys, wordpress):
    """The real cookie check, the real scan loop, the real command line."""
    from wpsecscan.checks import ALL_CHECKS
    only = [(cid, name, fn) for cid, name, fn, _agg in ALL_CHECKS if cid == "cookies"]
    monkeypatch.setattr(scanner, "select_checks", lambda *_a, **_k: only)
    out = tmp_path / "reports"
    code = _run_cli(monkeypatch, wordpress, "--out", str(out))
    shown = capsys.readouterr()
    assert "FATAL" not in shown.err
    assert code == 0
    assert "[/wp-login.php] wordpress_test_cookie" in shown.out
    assert len(list(out.glob("*.html"))) == len(list(out.glob("*.json"))) == 1


# ---------------------------------------------------------------------------
# 2. proxy
# ---------------------------------------------------------------------------
NO_SCHEME = ["127.0.0.1:8080", "proxy.example:8080", "proxy.example", "//proxy.example:8080",
             "http:/proxy.example:8080"]


@pytest.mark.parametrize("proxy", NO_SCHEME)
@pytest.mark.parametrize("auth", ["alice:s3cret", None])
def test_client_refuses_a_proxy_without_scheme(proxy, auth):
    with pytest.raises(ValueError, match="http://") as e:
        Client("https://example.com", proxy=proxy, proxy_auth=auth)
    assert "s3cret" not in str(e.value)


@pytest.mark.parametrize("proxy,auth", [
    ("alice:s3cret@proxy.example:8080", None),
    ("proxy.example:8080:alice:s3cret", None),
    ("alice:s3cret", "http://proxy.example:8080"),
])
def test_refusal_never_prints_a_login_from_the_address(proxy, auth):
    with pytest.raises(ValueError) as e:
        Client("https://example.com", proxy=proxy, proxy_auth=auth)
    assert "s3cret" not in str(e.value) and "alice" not in str(e.value)


def test_blanks_are_no_proxy_address_either():
    with pytest.raises(ValueError):
        Client("https://example.com", proxy="  ", proxy_auth=None)
    assert Client("https://example.com", proxy="", proxy_auth=None)._proxy_url is None


@pytest.mark.parametrize("proxy", ["http://proxy.example:8080", "https://proxy.example:8443"])
def test_client_still_takes_a_full_proxy_address(proxy):
    client = Client("https://example.com", proxy=proxy, proxy_auth="alice:s3cret")
    assert client._proxy_url == proxy.replace("://", "://alice:s3cret@")


@pytest.mark.parametrize("how", ["options", "environment"])
def test_command_refuses_to_start(monkeypatch, tmp_path, capsys, wordpress, how):
    seen: list[str] = []
    monkeypatch.setattr(_LoginPage, "do_GET", lambda self: seen.append(self.path))
    monkeypatch.setattr("wpsecscan.auto_update.notice", lambda _v: seen.append("update check"))
    argv = [wordpress, "--out", str(tmp_path / "r")]
    if how == "options":
        argv += ["--proxy", "127.0.0.1:9", "--proxy-auth", "alice:s3cret"]
    else:
        monkeypatch.setenv("WPSECSCAN_PROXY_URL", "127.0.0.1:9")
        monkeypatch.setenv("WPSECSCAN_PROXY_AUTH", "alice:s3cret")
    monkeypatch.setattr("sys.argv", ["wpsecscan", *argv])
    with pytest.raises(SystemExit) as e:
        cli.main()
    shown = capsys.readouterr()
    assert e.value.code == 64
    assert "the proxy address must start with http://" in shown.err
    assert "s3cret" not in shown.err + shown.out
    assert "Crash report" not in shown.err
    assert seen == []


def test_scan_refuses_for_every_other_caller(monkeypatch):
    monkeypatch.setenv("WPSECSCAN_PROXY_URL", "127.0.0.1:9")
    monkeypatch.setenv("WPSECSCAN_PROXY_AUTH", "alice:s3cret")
    with pytest.raises(ValueError, match="http://"):
        asyncio.run(scanner.scan("https://example.com"))


# ---------------------------------------------------------------------------
# 3. one address for the list, the consent and the scan
# ---------------------------------------------------------------------------
INVALID = [
    "foreign.test://allowed.test/",
    "foreign.test://allowed.test",
    "FOREIGN.TEST://allowed.test/",
    "1foreign.test://allowed.test/",
    "foreign.test:443://allowed.test/",
    "foreign.test:://allowed.test/",
    "ftp://allowed.test/",
    "file:///etc/passwd",
    "javascript://allowed.test/%0a",
    "x+http://allowed.test/",
    " foreign.test://allowed.test/",
    "https://foreign.test\\@allowed.test/",
    "https://allowed.test\\.foreign.test/",
    "https:\\\\foreign.test\\",
    "https://foreign.test\t@allowed.test/",
    "https://allowed.test\r\n.foreign.test/",
    "https://foreign.test %20@allowed .test/",
    "https://foreign.test%2f.allowed.test/",
    "//allowed.test/",
    "https:///allowed.test/",
    "https://:443/",
    "https://allowed.test:99999/",
    "https://allowed.test:abc/",
    "https://",
    "://allowed.test/",
    "?https://allowed.test/",
    "   ",
]


@pytest.mark.parametrize("aggressive", [False, True])
@pytest.mark.parametrize("target", INVALID)
def test_api_refuses_what_is_not_a_plain_web_address(recorder, monkeypatch, target, aggressive):  # noqa: F811
    monkeypatch.setenv("WPSECSCAN_API_ALLOWED_TARGETS", "allowed.test,*.allowed.test")
    monkeypatch.setenv("WPSECSCAN_OWNED_TARGETS", "allowed.test,*.allowed.test")
    status, body = _post_scan({"target": target, "aggressive": aggressive, "owned": True})
    assert (status, recorder.calls) == (400, [])
    assert body["error"].startswith("invalid target")
    assert api_server._SCAN_SLOTS._value == api_server._API_MAX_CONCURRENT


@pytest.mark.parametrize("target", INVALID)
def test_scan_and_consent_refuse_the_same_addresses(monkeypatch, target):
    monkeypatch.setenv("WPSECSCAN_OWNED_TARGETS", "allowed.test,*.allowed.test")
    assert consent.host_of(target) == ""
    assert consent.has_consent(target) is False
    with pytest.raises(ValueError):
        asyncio.run(scanner.scan(target, aggressive=True))


# (target, address the scan gets, host that is judged)
VALID = [
    ("allowed.test", "https://allowed.test", "allowed.test"),
    (" allowed.test ", "https://allowed.test", "allowed.test"),
    ("ALLOWED.test/Path?q=1", "https://ALLOWED.test/Path?q=1", "allowed.test"),
    ("HTTPS://Allowed.Test/", "https://Allowed.Test/", "allowed.test"),
    ("HtTp://allowed.test:8080/x", "http://allowed.test:8080/x", "allowed.test"),
    ("https://user:pw@allowed.test/", "https://user:pw@allowed.test/", "allowed.test"),
    ("https://foreign.test:443@allowed.test/", "https://foreign.test:443@allowed.test/", "allowed.test"),
    ("https://allowed.test./", "https://allowed.test./", "allowed.test"),
    ("allowed.test/?u=foreign.test://x", "https://allowed.test/?u=foreign.test://x", "allowed.test"),
    ("https://allowed.test/#https://foreign.test/", "https://allowed.test/#https://foreign.test/", "allowed.test"),
]
FOREIGN = [
    "foreign.test", "https://foreign.test/", "HTTPS://FOREIGN.TEST/",
    "https://allowed.test@foreign.test/", "https://allowed.test:443@foreign.test/",
    "allowed.test@foreign.test", "https://a@allowed.test@foreign.test/",
    "https://foreign.test/?x=allowed.test", "https://foreign.test/x://allowed.test/",
    "foreign.test/x://allowed.test/", "foreign.test?://allowed.test/", "foreign.test#://allowed.test/",
    "https://allowed.test.foreign.test/", "https://notallowed.test/", "http://[::1]/",
]


@pytest.mark.parametrize("target,address,host", VALID)
def test_api_judges_and_scans_one_address(recorder, monkeypatch, target, address, host):  # noqa: F811
    monkeypatch.setenv("WPSECSCAN_API_ALLOWED_TARGETS", host)
    status, body = _post_scan({"target": target, "aggressive": True, "owned": True})
    assert (status, body["consent"]) == (202, "granted")
    assert recorder.called.wait(5)
    _wait_idle(body["task_id"])
    assert recorder.calls[0]["target"] == address
    assert consent.host_of(target) == host


@pytest.mark.parametrize("target", FOREIGN)
def test_api_blocks_foreign_hosts_in_every_spelling(recorder, monkeypatch, target):  # noqa: F811
    monkeypatch.setenv("WPSECSCAN_API_ALLOWED_TARGETS", "allowed.test")
    status, _ = _post_scan({"target": target, "aggressive": True, "owned": True})
    assert (status, recorder.calls) == (403, [])


@pytest.mark.parametrize("target", FOREIGN)
def test_consent_for_one_host_is_not_consent_for_another(monkeypatch, target):
    monkeypatch.setenv("WPSECSCAN_OWNED_TARGETS", "allowed.test")
    assert consent.has_consent(target) is False


@pytest.mark.parametrize("target", [v[0] for v in VALID] + FOREIGN)
def test_the_judged_host_is_the_host_that_gets_the_requests(monkeypatch, target):
    """The scan really connects to the host the list and the consent looked at."""
    hosts: set[str] = set()

    async def _probe(client, _ctx):
        for path in ("/", "/wp-login.php"):
            hosts.add(httpx.URL(client.url(path)).host.rstrip("."))
        return []

    monkeypatch.setattr(scanner, "select_checks", lambda *_a, **_k: [("probe", "Probe", _probe)])
    asyncio.run(scanner.scan(target))
    assert hosts == {consent.host_of(target)}


def test_an_ordinary_target_is_left_as_it_was():
    for target in ("https://example.com", "http://192.0.2.7:8080/blog/", "https://example.com/?a=[b]",
                   "https://münchen.example/", "http://my_site.test/", "http://[::1]:8000/",
                   "https://www.bücher.example/", "https://shop.example.рф:8443/wp", "https://www.例え.test/",
                   "https://BLOG.Müller.example/", "https://xn--ls8h.example/", "https://www.xn--bcher-kva.example/"):
        assert consent.normalise_target(target) == target
    assert consent.normalise_target("example.com:8443/blog") == "https://example.com:8443/blog"


# Names that the two standards for international names turn into two domains.
TWO_READINGS = [
    ("https://faß.example/", "https://xn--fa-hia.example/"),
    ("faß.example:8443/wp", "https://xn--fa-hia.example:8443/wp"),
    ("https://me:pw@www.FAẞ.example/?u=faß.example", "https://me:pw@www.xn--fa-hia.example/?u=faß.example"),
    ("https://βόλος.example/", "https://xn--nxasmm1c.example/"),
]


@pytest.mark.parametrize("target,address", TWO_READINGS)
def test_a_name_with_two_readings_gets_one(recorder, monkeypatch, target, address):  # noqa: F811
    assert consent.normalise_target(target) == consent.normalise_target(address) == address
    host = consent.host_of(target)
    assert host.isascii() and host.encode("idna").decode() == httpx.URL(address).raw_host.decode() == host
    monkeypatch.setenv("WPSECSCAN_API_ALLOWED_TARGETS", target)
    status, body = _post_scan({"target": target, "aggressive": True, "owned": True})
    assert (status, body["consent"]) == (202, "granted")
    assert recorder.called.wait(5)
    _wait_idle(body["task_id"])
    assert recorder.calls[0]["target"] == address
    # The other reading is another domain.
    other = "fass.example" if "fa" in host else "βόλοσ.example"
    assert _post_scan({"target": f"https://{other}/"})[0] == 403


def test_owned_international_names_survive_a_save():
    names = {"www.bücher.example", "shop.example.рф", "example.org", "*.müller.example"}
    consent._save_owned(names)
    assert consent.add_owned("example.com") == names | {"example.com"} == consent.load_owned()
    assert consent.has_consent("https://www.bücher.example/") and consent.has_consent("a.müller.example")


@pytest.mark.parametrize("entry", ["*.allowed.test", "https://*.allowed.test", "http://*.allowed.test/"])
def test_a_wildcard_entry_may_carry_a_scheme(monkeypatch, entry):
    monkeypatch.setenv("WPSECSCAN_API_ALLOWED_TARGETS", entry)
    assert api_server._target_allowed("https://a.allowed.test/")
    assert not api_server._target_allowed("https://allowed.test.foreign.test/")
    # An IPv6 address can carry a name after "%", and is still under no domain.
    assert not api_server._target_allowed("http://[::1%.allowed.test]/")


@pytest.mark.parametrize("entry,inside,outside", [
    ("*.bücher.example", ["a.bücher.example", "faß.bücher.example", "a.xn--bcher-kva.example"],
     ["bücher.example", "a.bucher.example", "abücher.example"]),
    ("*.xn--bcher-kva.example", ["a.bücher.example", "faß.bücher.example"], ["xn--bcher-kva.example"]),
    ("bücher.example", ["bücher.example", "https://BÜCHER.example/", "xn--bcher-kva.example"], ["a.bücher.example"]),
])
def test_international_entries_match_every_spelling(monkeypatch, entry, inside, outside):
    monkeypatch.setenv("WPSECSCAN_API_ALLOWED_TARGETS", entry)
    assert [t for t in inside if not api_server._target_allowed(t)] == []
    assert [t for t in outside if api_server._target_allowed(t)] == []


@pytest.mark.parametrize("entry", ["*.allowed.test", "https://*.allowed.test", "https://allowed.test/x"])
def test_owned_command_names_what_it_added_and_removed(capsys, entry):
    stored = consent._norm_entry(entry)
    cli._cmd_owned(["add", entry])
    assert consent.load_owned() == {stored} and f"added: {stored}" in capsys.readouterr().out
    cli._cmd_owned(["remove", entry])
    assert consent.load_owned() == set() and stored in capsys.readouterr().out


@pytest.mark.parametrize("stored,removed", [
    ("bücher.example", "xn--bcher-kva.example"), ("xn--bcher-kva.example", "https://BÜCHER.example/"),
    ("*.bücher.example", "*.xn--bcher-kva.example"),
])
def test_removing_an_owned_name_works_in_every_spelling(capsys, stored, removed):
    consent._save_owned({stored, "example.org"})
    cli._cmd_owned(["remove", removed])
    assert consent.load_owned() == {"example.org"} and "removed: " in capsys.readouterr().out
    assert not consent.has_consent("a.bücher.example") and not consent.has_consent("bücher.example")


@pytest.mark.parametrize("name", ["nothere.test", "*.com", "ftp://alice:s3cret@one.test", ""])
def test_removing_an_unknown_name_says_so(capsys, name):
    consent._save_owned({"example.org"})
    cli._cmd_owned(["remove", name])
    shown = capsys.readouterr().out
    assert consent.load_owned() == {"example.org"} and "nothing was removed" in shown and "s3cret" not in shown


def test_message_about_a_bad_address_holds_no_login(monkeypatch, capsys):
    assert _run_cli(monkeypatch, "ftp://alice:s3cret@one.test/", reports=[]) == 64
    shown = capsys.readouterr()
    assert "one.test" in shown.err and "s3cret" not in shown.err + shown.out


def test_a_wildcard_entry_with_a_scheme_can_be_too_broad_as_well():
    assert consent._norm_entry("https://*.com") == ""


def test_command_names_a_bad_address_and_scans_the_others(monkeypatch, tmp_path, capsys):
    (tmp_path / "sites.txt").write_text("ftp://one.test\nhttps://two.test\n", encoding="utf-8")
    out = tmp_path / "r"
    code = _run_cli(monkeypatch, "--file", str(tmp_path / "sites.txt"), "--out", str(out), "--json-only",
                    reports=[_report()])
    shown = capsys.readouterr()
    assert code == 64
    assert "ftp://one.test" in shown.err and "Crash report" not in shown.err
    assert [p.name.split("-")[1] for p in out.glob("*.json")] == ["two.test"]


def test_one_line_output_keeps_the_exit_code_of_a_bad_address(monkeypatch, tmp_path, capsys):
    (tmp_path / "sites.txt").write_text("ftp://one.test\nhttps://two.test\n", encoding="utf-8")
    code = _run_cli(monkeypatch, "--file", str(tmp_path / "sites.txt"), "--tldr", "--out", str(tmp_path / "r"),
                    reports=[_report()])
    assert code == 64 and "score=" in capsys.readouterr().out


def test_command_with_only_a_bad_address_starts_nothing(monkeypatch, capsys):
    code = _run_cli(monkeypatch, "ftp://one.test", reports=[])
    assert code == 64
    assert "Crash report" not in capsys.readouterr().err
