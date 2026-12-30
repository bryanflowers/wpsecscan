"""v2.9.0 W0b — ownership-consent gate for aggressive scans.

`scanner.scan()` consults this module before any check runs. When a caller asks
for ``aggressive=True`` and no consent is recorded for the target host, the scan
is downgraded to passive and an info finding (check id ``consent_gate``) is
added to the report. Nothing here raises: a corrupt or unreadable owned-targets
file is treated as empty, and every failure resolves to "no consent".

Consent sources, in precedence order:

1. An explicit ``consent=True`` / ``consent=False`` passed to ``scan()``
   (the ``--owned`` CLI flag maps to ``True``). An explicit value always wins.
2. The ``WPSECSCAN_OWNED_TARGETS`` environment variable: ``1`` / ``true`` /
   ``yes`` / ``*`` grants consent for every target; otherwise a comma-separated
   host list (case-insensitive; ``example.com`` matches that host exactly,
   ``*.example.com`` matches its subdomains).
3. The owned-targets file ``<home>/owned_targets.json`` shaped
   ``{"hosts": ["example.com", ...]}``, where ``<home>`` is ``WPSECSCAN_HOME``
   or ``~/.wpsecscan``. Entries use the same matching rules as the env list.

Entries that are a bare single label (``com``), a public suffix (``co.uk``) or a
wildcard on one of those (``*.com``) are ignored when matching and rejected by
``add_owned``. The literal ``1`` / ``true`` / ``yes`` / ``*`` env values stay
"every target"; that is the documented opt-out, not a suffix wildcard.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Mapping
from urllib.parse import urlsplit

from .models import Finding

ENV_OWNED_TARGETS = "WPSECSCAN_OWNED_TARGETS"
OWNED_FILE_NAME = "owned_targets.json"
CONSENT_CHECK_ID = "consent_gate"

_ALL_TOKENS = frozenset({"1", "true", "yes", "*"})


def _home() -> Path:
    # Same resolution as the other modules (analytics, config, branding, ...):
    # WPSECSCAN_HOME wins, otherwise ~/.wpsecscan (Path.home() honours HOME /
    # USERPROFILE, so a sandboxed home is respected). Does not create the dir.
    return Path(os.environ.get("WPSECSCAN_HOME") or (Path.home() / ".wpsecscan"))


def owned_path() -> Path:
    return _home() / OWNED_FILE_NAME


def normalise_target(target: str) -> str:
    """The one address that the target list, the consent and the scan all use.

    A bare host gets ``https://`` in front and the scheme is written in small
    letters. A name such as ``faß.de``, which the two standards for international
    names turn into two different domains, is written as the one that httpx uses.
    Everything else stays as it was given. Raises ValueError for anything that is
    not a plain http or https address, so that no two readers of the address can
    see two different hosts in it.
    """
    t = (target or "").strip()
    if not t:
        raise ValueError("no address given")
    if "\\" in t or any(ord(c) < 32 or ord(c) == 127 for c in t):
        raise ValueError("the address holds a backslash or a control character")
    scheme, sep, rest = t.partition("://")
    if sep and not re.search(r"[/?#]", scheme):
        if scheme.lower() not in ("http", "https"):
            raise ValueError("the address must start with http:// or https://")
        t = f"{scheme.lower()}://{rest}"
    else:
        t = "https://" + t

    import httpx  # what connects in the end: its reading of the host has to be the same
    try:
        parts = urlsplit(t)
        host = (parts.hostname or "").lower()
        parts.port  # noqa: B018 - raises ValueError for a port that is not one
        sent_to = httpx.URL(t).raw_host.decode("ascii").lower()
        if ":" not in host and re.search(r"[^a-z0-9._\-\u0080-\U0010ffff]", host):
            raise ValueError
        judged = host if host.isascii() else httpx.URL(f"https://{host}").raw_host.decode("ascii").lower()
    except (ValueError, httpx.InvalidURL):
        raise ValueError("the address is not a valid web address") from None
    if not host or judged != sent_to:
        raise ValueError("the address has no clear host name")
    if not host.isascii():
        try:
            by_socket = host.encode("idna").decode("ascii").lower()  # what Python's sockets look up
        except UnicodeError:
            by_socket = ""
        if by_socket != sent_to:
            user, at, hostport = parts.netloc.rpartition("@")
            _, colon, port = hostport.partition(":")
            t = t.replace(parts.netloc, f"{user}{at}{sent_to}{colon}{port}", 1)
    return t


def host_of(target: str) -> str:
    """Lowercased hostname from a URL or bare host (port, userinfo, path stripped).

    Empty for an address that `normalise_target` refuses.
    """
    try:
        host = urlsplit(normalise_target(target)).hostname or ""
    except ValueError:
        return ""
    return host.lower().rstrip(".")


# Second-level labels that, directly under a two-letter country TLD, form a public
# suffix (co.uk, com.au, ac.jp, ...). Not a full public-suffix list: it exists so
# that the obvious "grant a whole registry" entries are refused.
_SLD_UNDER_CCTLD = frozenset({
    "co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go", "gob", "mil",
    "nom", "ltd", "plc", "sch", "id", "web", "info",
})


def _too_broad(host: str) -> bool:
    """True for a bare TLD / single label (``com``) or a public suffix (``co.uk``).

    A wildcard on such a base (``*.com``, ``*.co.uk``) would grant consent for a
    whole registry, so it is never honoured. IPv6 literals are left alone.
    """
    if not host or ":" in host:
        return False
    labels = host.split(".")
    if len(labels) < 2:
        return True
    return len(labels) == 2 and labels[0] in _SLD_UNDER_CCTLD and len(labels[1]) == 2


def _norm_entry(entry: str) -> str:
    """Normalise an owned-list entry; keeps a leading ``*.`` wildcard.

    Returns ``""`` (entry ignored) for anything invalid or too broad to be a
    single owner's domain: a bare single label or public suffix, or a wildcard
    whose base is one.
    """
    e = (entry or "").strip().lower()
    if not e:
        return ""
    if e in _ALL_TOKENS:
        return e
    e = re.sub(r"^https?://(?=\*\.)", "", e)
    if e.startswith("*."):
        rest = host_of(e[2:])
        return "*." + rest if rest and not _too_broad(rest) else ""
    h = host_of(e)
    return "" if _too_broad(h) else h


def _as_sent(host: str) -> str:
    """An international name in the ASCII form that is looked up; others unchanged."""
    if host.isascii():
        return host
    import httpx
    try:
        return httpx.URL(f"https://{host}").raw_host.decode("ascii").lower()
    except (ValueError, httpx.InvalidURL):
        return host


def _entry_as_sent(entry: str) -> str:
    return "*." + _as_sent(entry[2:]) if entry.startswith("*.") else _as_sent(entry)


def _entry_matches(entry: str, host: str) -> bool:
    if not entry or not host:
        return False
    host = _as_sent(host)
    entry = _entry_as_sent(entry)
    if entry.startswith("*."):
        # "*.example.com" -> ".example.com"; an IPv6 address is under no domain.
        return ":" not in host and host.endswith(entry[1:])
    return entry == host


def load_owned() -> set[str]:
    """Hosts recorded in the owned-targets file. Corrupt / missing file -> empty set."""
    try:
        blob = json.loads(owned_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    if not isinstance(blob, dict):
        return set()
    hosts = blob.get("hosts")
    if not isinstance(hosts, list):
        return set()
    out: set[str] = set()
    for h in hosts:
        if isinstance(h, str):
            n = _norm_entry(h)
            if n:
                out.add(n)
    return out


def _save_owned(hosts: set[str]) -> None:
    p = owned_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps({"hosts": sorted(hosts)}, indent=2), encoding="utf-8")
    os.replace(tmp, p)


def add_owned(host: str) -> set[str]:
    """Record `host` (hostname, URL or ``*.domain``) as owned. Returns the new set.

    Raises ValueError for an empty entry, ``*``, a bare single label (``com``) or
    public suffix (``co.uk``), and a wildcard on one of those (``*.com``).
    """
    entry = _norm_entry(host)
    if not entry or entry in _ALL_TOKENS:
        raise ValueError(f"not a valid host to record as owned: {host!r}")
    hosts = load_owned()
    hosts.add(entry)
    _save_owned(hosts)
    return hosts


def remove_owned(host: str) -> set[str]:
    """Remove `host` from the owned list. Returns the new set (unchanged if absent)."""
    entry = _norm_entry(host)
    hosts = load_owned()
    # An international name goes in every spelling, as _entry_matches reads it.
    left = {h for h in hosts if _entry_as_sent(h) != _entry_as_sent(entry)}
    if left != hosts:
        _save_owned(left)
    return left


def _env_matches(value: str, host: str) -> bool:
    for token in value.split(","):
        n = _norm_entry(token)
        if n in _ALL_TOKENS or _entry_matches(n, host):
            return True
    return False


def has_consent(
    target: str,
    *,
    explicit: bool | None = None,
    env: Mapping[str, str] | None = None,
) -> bool:
    """True when the operator has granted aggressive-scan consent for `target`.

    Never raises; any failure resolves to False.
    """
    if explicit is True:
        return True
    if explicit is False:
        return False
    try:
        host = host_of(target)
        environ = os.environ if env is None else env
        value = (environ.get(ENV_OWNED_TARGETS) or "").strip()
        if value and _env_matches(value, host):
            return True
        return any(_entry_matches(e, host) for e in load_owned())
    except Exception:  # noqa: BLE001 — the gate must never crash a scan
        return False


def consent_downgrade_finding(target: str) -> Finding:
    host = host_of(target) or target
    return Finding(
        severity="info",
        title=f"Aggressive mode downgraded to passive: no ownership consent recorded for {host}",
        evidence=(
            "Aggressive checks send active payloads and must only run against sites you "
            "own or are authorised to test. Grant consent with one of: the --owned flag "
            f"on this run; the {ENV_OWNED_TARGETS} environment variable (1, or a "
            f"comma-separated host list); or `wpsecscan owned add {host}`."
        ),
        remediation=f"Confirm you own or are authorised to test {host}, grant consent, and re-run.",
        url=target,
        extra={"check": CONSENT_CHECK_ID, "host": host},
    )
