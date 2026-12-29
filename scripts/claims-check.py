#!/usr/bin/env python3
"""Claims check — compare the numbers and phrases in the docs against the code.

Computes the countable facts from CODE (registry size, subcommands, emit
formats, push providers, AI helpers, proof helpers, compliance frameworks,
`--format` choices, CVE sources), then scans the root documents listed in
_ROOT_DOCS, pyproject.toml (description) and docs/*.md for (case-insensitively
for the phrases; browser-extension/**/manifest.json and ci/ are scanned for
the dead-host phrases only)

  * number-claims next to the words checks / subcommands / formats /
    providers / helpers / frameworks / verifiers / monitors / sources that
    disagree with the computed values, and
  * phrases that must not appear: FORBIDDEN (channels that do not exist, old
    claims, dead hosts) and the phrases in scripts/claims-retired.txt (one
    for each sentence that was removed because the code does not do what it
    said).

Two files are tied to the code as well:

  * docs/known-limits.json, the one place where the limits of the current
    release are written down. Every check, subcommand and option it names must
    exist, and every proof must point to a line in this repository.
  * FEATURES.md, which is generated from the code and docs/known-limits.json.

Usage:  python scripts/claims-check.py [REPO_ROOT] [--write] [--site DIR]

  --write      write FEATURES.md (and, with --site, the website's copy of
               docs/known-limits.json) before comparing
  --site DIR   also check a checkout of the website: the retired phrases in
               its pages and llms files, and its copy of docs/known-limits.json

Exit status 1 on any mismatch. Stdlib only, Python 3.10+.
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import inspect
import json
import os
import re
import sys
import tempfile
from pathlib import Path

# Phrases that must not appear in the scanned files.
FORBIDDEN = (
    r"SLSA L3",
    r"SLSA Level 3",
    r"intoto",
    r"10 PoC",
    r"10 always-on",
    r"8 free sources",
    r"every check is tagged with .*CWE",
    r"winget install",
    r"brew install",
    r"snap install",
    r"choco install",
    r"yay -S",
    r"ghcr\.io",
    r"docker pull",
    r"wpsecscan scan ",
    r"--verify-exploits",
    r"BUG-BOUNTY",
    r"wpsecscan\.dev",
    r"wpsecscan\.org",
    r"\b1066\b",
    r"\b1097\b",
)

# One phrase for each sentence that was removed from the documents or the website,
# one per line: the file it stood in, a tab, the exact words. Plain text, not a
# pattern; upper and lower case and line breaks make no difference.
RETIRED_FILE = Path(__file__).resolve().parent / "claims-retired.txt"


def load_retired(path: Path = RETIRED_FILE) -> list[str]:
    phrases: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            phrases.append(line.partition("\t")[2].strip())
    return phrases


# Mark-up that can stand between two words of a sentence without changing it.
_MARKUP = re.compile(r"""<[^<>]*>|\*+|__|`|\{(['"])\s\1\}|&nbsp;|\]\([^()\s]*\)|\[|^[ \t]*>[ \t]?""", re.MULTILINE)


def _plain(text: str) -> str:
    """text without mark-up; line breaks stay, so line numbers stay right."""
    return _MARKUP.sub(lambda m: "\n" * m.group(0).count("\n") + (" " if m.group(0)[:3] in ("{' ", '{" ', "&nb", "<br") else ""), text)


def _retired_in(text: str, rel: str, phrases: list[str]) -> list[str]:
    """Retired phrases in text: any case, across line breaks, with or without mark-up."""
    out: list[str] = []
    hays = [(h, " ".join(h.split()).casefold()) for h in (text, _plain(text))]
    for phrase in phrases:
        for (hay, flat), needle in zip(hays, (phrase, _plain(phrase)), strict=True):
            words = needle.split()
            if len("".join(words)) < 8 or " ".join(words).casefold() not in flat:
                continue
            m = re.search(r"\s+".join(re.escape(w) for w in words), hay, re.IGNORECASE)
            line = hay.count("\n", 0, m.start()) + 1 if m else 1
            out.append(f"{rel}:{line}: retired phrase: {phrase[:100]}")
            break
    return out


def _scan_retired(path: Path, rel: str, phrases: list[str]) -> list[str]:
    return _retired_in(path.read_text(encoding="utf-8", errors="replace"), rel, phrases)


# The dead-host subset of FORBIDDEN. Also scanned in files that are not prose docs
# (browser-extension manifests, ci/ templates), where the other phrases do not apply.
DEAD_HOSTS = (
    r"wpsecscan\.dev",
    r"wpsecscan\.org",
)

# A line containing this marker is skipped by the number scan (not by FORBIDDEN),
# e.g. `<!-- claims-check: ignore -->` after a historical figure.
IGNORE_MARKER = "claims-check: ignore"

# keyword (regex) -> key into the computed-facts dict
_KEYWORDS = (
    (r"checks?", "checks"),
    (r"sub-?commands?", "subcommands"),
    (r"(?:report |output |emit )?formats?", "formats"),
    (r"(?:push )?providers?", "providers"),
    (r"helpers?", "helpers"),
    (r"frameworks?", "frameworks"),
    (r"(?:verifiers?|provers?)", "provers"),
    (r"monitors?", "monitors"),
    (r"sources?", "sources"),
)

# Numbers that are legitimate for each keyword (several code-derived counts can
# honestly sit next to the same word, e.g. 295 checks / 294 non-auth / 31 aggressive).
_ALLOWED_KEYS = {
    "checks": ("checks", "checks_non_auth", "aggressive", "passive"),
    "subcommands": ("subcommands",),
    "formats": ("formats", "emit_formats"),
    "providers": ("providers",),
    "helpers": ("helpers",),
    "frameworks": ("frameworks",),
    "provers": ("provers",),
    "monitors": ("monitors",),
    "sources": ("sources",),
}

_NUM_CLAIM = re.compile(
    r"(?<![\w.])(\d[\d,]*)(\+?)(?:-|\s+)"
    r"(?:[A-Za-z][\w/.\-]*\s+){0,2}?"
    r"(" + "|".join(k for k, _ in _KEYWORDS) + r")\b",
    re.IGNORECASE,
)

# Historical files: number-claims there describe past releases, so only the
# forbidden-phrase scan applies.
_HISTORICAL = {"whats-new.md", "CHANGELOG.md"}


@contextlib.contextmanager
def _sandbox_home():
    """Point HOME-ish env vars at a throwaway dir while importing the package."""
    keys = ("HOME", "USERPROFILE", "WPSECSCAN_HOME", "WPSECSCAN_NO_LIVE")
    saved = {k: os.environ.get(k) for k in keys}
    with tempfile.TemporaryDirectory(prefix="wpsec-claims-") as tmp:
        os.environ["HOME"] = tmp
        os.environ["USERPROFILE"] = tmp
        os.environ["WPSECSCAN_HOME"] = tmp
        os.environ["WPSECSCAN_NO_LIVE"] = "1"
        try:
            yield
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


def _format_choices(main_py: Path) -> list[str]:
    """`--format` values, read from the add_argument(...) call's help text."""
    tree = ast.parse(main_py.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "add_argument" and node.args):
            continue
        first = node.args[0]
        if not (isinstance(first, ast.Constant) and first.value == "--format"):
            continue
        for kw in node.keywords:
            if kw.arg == "help" and isinstance(kw.value, ast.Constant):
                m = re.search(r"Supported:\s*([\w,\-]+)", kw.value.value)
                if m:
                    return [x for x in m.group(1).split(",") if x]
    return []


def _compliance_keys(root: Path) -> set[str]:
    keys: set[str] = set()
    for name in ("compliance_map.json", "compliance_v2.json", "compliance_extra.json"):
        data = json.loads((root / "wpsecscan" / "data" / name).read_text(encoding="utf-8"))
        for cid, entry in data.items():
            if cid.startswith("_") or not isinstance(entry, dict):
                continue
            keys.update(k for k in entry if not k.startswith("_"))
    return keys


def compute_facts(root: Path) -> dict:
    """Countable facts, derived from the code under `root`."""
    root = Path(root)
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    with _sandbox_home():
        from wpsecscan import __main__ as m
        from wpsecscan import prove
        from wpsecscan.checks import ALL_CHECKS

        push_src = inspect.getsource(m._cmd_push)
        block = push_src.split("dispatch: dict[str, tuple[str, str]] = {", 1)[1].split("\n    }", 1)[0]
        providers = re.findall(r'^\s+"([\w-]+)":\s*\(', block, re.MULTILINE)
        ai_subs = set(re.findall(r'\bsub == "([\w-]+)"', inspect.getsource(m._cmd_ai)))
        formats = _format_choices(root / "wpsecscan" / "__main__.py")
        aggressive = sum(1 for c in ALL_CHECKS if c[3])
        feed_src = (root / "scripts" / "aggregate-cve-feed.py").read_text(encoding="utf-8")
        sources_block = feed_src.split("SOURCES = {", 1)[1].split("}", 1)[0]
        sources = re.findall(r'^\s+"(\w+)":', sources_block, re.MULTILINE)
        facts = {
            "checks": len(ALL_CHECKS),
            "aggressive": aggressive,
            "passive": len(ALL_CHECKS) - aggressive,
            "checks_non_auth": sum(1 for c in ALL_CHECKS if c[0] != "authenticated"),
            "subcommands": len(m.SUBCOMMAND_HELP),
            "emit_formats": len(m._EMIT_DISPATCH),
            "providers": len(providers),
            "helpers": len(ai_subs),
            "provers": len(prove.PROVERS),
            "frameworks": len(_compliance_keys(root)),
            "formats": len(formats),
            "monitors": 1,  # continuous_monitor.py is the single monitor module
            "sources": len(sources),
        }
    return facts


# Root documents that say what the program has or does. CHANGELOG.md is history.
_ROOT_DOCS = (
    "README.md", "FEATURES.md", "ROADMAP.md", "DEPENDENCIES.md", "CONTRIBUTING.md",
    "SECURITY.md", "SDK.md", "DISTRIBUTED-SCAN.md", "ECOSYSTEM-INTEGRATIONS.md",
    "CODE-SIGNING.md", "pyproject.toml",
)


def _scan_files(root: Path) -> list[Path]:
    files = [root / name for name in _ROOT_DOCS]
    docs = root / "docs"
    if docs.is_dir():
        files.extend(sorted(docs.glob("*.md")))
        files.append(docs / "_config.yml")
    return [f for f in files if f.is_file()]


def _dead_host_files(root: Path) -> list[Path]:
    """Non-prose files that can carry a dead host: extension manifests + ci/ templates."""
    files: list[Path] = []
    ext = root / "browser-extension"
    if ext.is_dir():
        files.extend(sorted(ext.rglob("manifest.json")))
    ci = root / "ci"
    if ci.is_dir():
        files.extend(sorted(p for p in ci.rglob("*") if p.is_file()))
    return files


def _scan_dead_hosts(path: Path, rel: str) -> list[str]:
    out: list[str] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    for lineno, line in enumerate(text.splitlines(), 1):
        for pat in DEAD_HOSTS:
            if re.search(pat, line, re.IGNORECASE):
                out.append(f"{rel}:{lineno}: forbidden phrase /{pat}/: {line.strip()[:120]}")
    return out


def _scan_text(path: Path, rel: str, facts: dict, verified: list[int]) -> list[str]:
    out: list[str] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.name == "pyproject.toml":
        # Only the description string is a public claim.
        m = re.search(r'^description\s*=\s*"(.*)"\s*$', text, re.MULTILINE)
        text = m.group(1) if m else ""
    historical = path.name in _HISTORICAL
    for lineno, line in enumerate(text.splitlines(), 1):
        for pat in FORBIDDEN:
            if re.search(pat, line, re.IGNORECASE):
                out.append(f"{rel}:{lineno}: forbidden phrase /{pat}/: {line.strip()[:120]}")
        if historical or IGNORE_MARKER in line:
            continue
        for m in _NUM_CLAIM.finditer(line):
            # Incremental / partial counts ("26 new checks", "7 other sources")
            # are not claims about the totals.
            if re.search(r"\b(?:new|other|more|extra|additional|consecutive)\b", m.group(0), re.IGNORECASE):
                continue
            num = int(m.group(1).replace(",", ""))
            plus = bool(m.group(2))
            word = m.group(3).lower()
            fkey = next(k for pat, k in _KEYWORDS if re.fullmatch(pat, word, re.IGNORECASE))
            allowed = [facts[k] for k in _ALLOWED_KEYS[fkey]]
            ok = num in allowed or (plus and num <= max(allowed))
            if ok:
                verified[0] += 1
            else:
                out.append(
                    f"{rel}:{lineno}: claims {m.group(0).strip()!r}; code says "
                    f"{fkey}={'/'.join(str(a) for a in allowed)}"
                )
    return out


# ---------------------------------------------------------------------------
# docs/known-limits.json
# ---------------------------------------------------------------------------
LIMITS_FILE = "docs/known-limits.json"
SITE_LIMITS_FILE = "src/data/known-limits.json"
_DATE = re.compile(r"20\d\d-\d\d-\d\d")


def load_limits(root: Path) -> dict:
    return json.loads((Path(root) / LIMITS_FILE).read_text(encoding="utf-8"))


def _registry(root: Path):
    root = Path(root)
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    with _sandbox_home():
        from wpsecscan import __main__ as m
        from wpsecscan import __version__
        from wpsecscan.checks import ALL_CHECKS
        return m, __version__, list(ALL_CHECKS)


def _main_flags(root: Path) -> list[str]:
    """Long option names of the scan parser, in source order."""
    main_py = Path(root).joinpath("wpsecscan", "__main__.py")
    tree = ast.parse(main_py.read_text(encoding="utf-8"))
    flags: list[str] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.FunctionDef) and node.name == "main"):
            continue
        for call in ast.walk(node):
            if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and call.func.attr == "add_argument"):
                names = [a.value for a in call.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
                long = next((n for n in names if n.startswith("--")), None)
                if long:
                    flags.append(long)
    return flags


def _command_name(entry: str) -> str:
    return entry.split()[0]


def limit_entries(data: dict) -> list[tuple[str, dict]]:
    """Every entry of the limits file that carries a text and a proof."""
    out = [(e["id"], e) for e in data["default_scan"]["items"] + data["feed"]["items"] + data["limits"]]
    for group in ("checks", "commands", "flags"):
        out += [(f"{group}.{name}", e) for name, e in data[group].items()]
    return out


def check_limits(root: Path) -> list[str]:
    """The limits file must name things that exist, each with a proof that exists."""
    root = Path(root)
    data = load_limits(root)
    m, version, registry = _registry(root)
    out: list[str] = []

    def bad(msg: str) -> None:
        out.append(f"{LIMITS_FILE}: {msg}")

    if data.get("release") != version:
        bad(f"release is {data.get('release')!r}, the code is {version!r}: read the limits again")
    for where, block in (("top", data), ("feed", data["feed"])):
        if not _DATE.fullmatch(str(block.get("read_on", ""))):
            bad(f"{where}: read_on is not a date")
    known = {
        "checks": {c[0] for c in registry},
        "commands": {_command_name(c) for c, _ in m.SUBCOMMAND_HELP},
        "flags": set(_main_flags(root)),
    }
    for group, names in known.items():
        for name in data[group]:
            if name not in names:
                bad(f"{group}: {name} does not exist in the code")
    text = json.dumps(data, ensure_ascii=False)
    phrases = load_retired()
    for name, e in [("default_scan", {"text": data["default_scan"].get("short", "")}), *limit_entries(data)]:
        out.extend(_retired_in(str(e.get("text", "")), f"{LIMITS_FILE} {name}", phrases))
    for pat in FORBIDDEN:
        if re.search(pat, text, re.IGNORECASE):
            bad(f"forbidden phrase /{pat}/")
    seen: set[str] = set()
    for name, e in limit_entries(data):
        if name in seen:
            bad(f"double id {name}")
        seen.add(name)
        if not e.get("text"):
            bad(f"{name}: no text")
        if not e.get("proof"):
            bad(f"{name}: no proof")
        for pr in e.get("proof") or []:
            path, _, line = pr.partition(":")
            f = root.joinpath(*path.split("/"))
            if not f.is_file():
                bad(f"{name}: proof {pr} is not a file")
            elif not f.resolve().as_posix().endswith("/" + path):
                bad(f"{name}: proof {pr} has the wrong upper or lower case")
            elif line:
                ends = [int(n) for n in line.split("-")]
                size = len(f.read_text(encoding="utf-8", errors="replace").splitlines())
                if not 1 <= ends[0] <= ends[-1]:
                    bad(f"{name}: proof {pr} is not a line range")
                elif ends[-1] > size:
                    bad(f"{name}: proof {pr} is past the end of the file")
    return out


# ---------------------------------------------------------------------------
# FEATURES.md (generated)
# ---------------------------------------------------------------------------
def _categories(root: Path) -> dict[str, str]:
    """{check id: display category} from the front matter of docs/checks/*.md."""
    out: dict[str, str] = {}
    for p in sorted(Path(root).joinpath("docs", "checks").glob("*.md")):
        text = p.read_text(encoding="utf-8")
        cid = re.search(r"^id: (\S+)$", text, re.MULTILINE)
        cat = re.search(r'^category: "(.*)"$', text, re.MULTILINE)
        if cid and cat:
            out[cid.group(1)] = cat.group(1)
    return out


def _cell(text: str) -> str:
    parts = text.replace("|", "\\|").replace("\n", " ").split("`")
    return "`".join(p if i % 2 else p.replace("<", "&lt;") for i, p in enumerate(parts))  # in `code`, < stays


def render_features(root: Path, facts: dict) -> str:
    """FEATURES.md: only what the code's own tables hold, plus the known limits."""
    root = Path(root)
    data = load_limits(root)
    m, version, registry = _registry(root)
    cats = _categories(root)
    out: list[str] = []
    a = out.append
    a("# WPSecScan: what is in the program")
    a("")
    a("<!-- Generated by scripts/claims-check.py --write. Do not edit by hand: change the code or docs/known-limits.json. -->")
    a("")
    a(f"This list is generated from the code of v{version} and from [docs/known-limits.json](docs/known-limits.json).")
    a("A test fails when it differs from either. The names are the ones the program uses. Where a name")
    a("promises more than the code does, the last column says what really happens in this release.")
    a("")
    a("| What | Count | Counted in |")
    a("|------|-------|------------|")
    for label, value, src in (
        ("Checks that run without credentials", facts["checks_non_auth"], "`wpsecscan/checks/__init__.py` (`ALL_CHECKS`)"),
        ("The `authenticated` check (needs `--auth-user`)", facts["checks"] - facts["checks_non_auth"], "the same table"),
        ("Of these, aggressive", facts["aggressive"], "the same table"),
        ("Subcommands", facts["subcommands"], "`wpsecscan/__main__.py` (`SUBCOMMAND_HELP`)"),
        ("Values for `--format`", facts["formats"], "`wpsecscan/__main__.py` (`--format`)"),
        ("Formats for `wpsecscan emit`", facts["emit_formats"], "`wpsecscan/__main__.py` (`_EMIT_DISPATCH`)"),
        ("Names for `wpsecscan push`", facts["providers"], "`wpsecscan/__main__.py` (`_cmd_push`)"),
        ("Names for `wpsecscan ai`", facts["helpers"], "`wpsecscan/__main__.py` (`_cmd_ai`)"),
    ):
        a(f"| {label} | {value} | {src} |")
    a("")
    a("## Checks")
    a("")
    a(data["default_scan"]["short"])
    a("")
    order: list[str] = []
    for cid, *_ in registry:
        cat = cats.get(cid, "Other")
        if cat not in order:
            order.append(cat)
    for cat in order:
        a(f"### {cat}")
        a("")
        a(f"| Check | Name in the program | Aggressive | Limit in v{version} |")
        a("|-------|---------------------|------------|---------------------|")
        for cid, name, _fn, aggressive in registry:
            if cats.get(cid, "Other") != cat:
                continue
            note = data["checks"].get(cid, {}).get("text", "")
            a(f"| [`{cid}`](docs/checks/{cid}.md) | {_cell(name)} | {'yes' if aggressive else 'no'} | {_cell(note)} |")
        a("")
    a("## Subcommands")
    a("")
    a("`wpsecscan <subcommand> --help` prints the options.")
    a("")
    a(f"| Subcommand | Limit in v{version} |")
    a("|------------|---------------------|")
    for entry, _help in m.SUBCOMMAND_HELP:
        note = data["commands"].get(_command_name(entry), {}).get("text", "")
        a(f"| `{entry}` | {_cell(note)} |")
    a("")
    a("## Formats and destinations")
    a("")
    for label, names in _name_lists(root, m):
        a(f"- {label}: " + ", ".join(f"`{n}`" for n in names))
    a("")
    a("## Options of a scan")
    a("")
    a("`wpsecscan --help` explains each one.")
    a("")
    a(", ".join(f"`{f}`" for f in _main_flags(root)))
    a("")
    if data["flags"]:
        a(f"| Option | Limit in v{version} |")
        a("|--------|---------------------|")
        for flag, e in data["flags"].items():
            a(f"| `{flag}` | {_cell(e['text'])} |")
        a("")
    a("## Known limits")
    a("")
    a(f"Read in the code of v{version} on {data['read_on']}.")
    a("")
    for e in data["limits"]:
        a(f"- {e['text']}")
    return "\n".join(out).rstrip("\n") + "\n"


def _name_lists(root: Path, m) -> list[tuple[str, list[str]]]:
    push_src = inspect.getsource(m._cmd_push)
    block = push_src.split("dispatch: dict[str, tuple[str, str]] = {", 1)[1].split("\n    }", 1)[0]
    ai: list[str] = []
    for name in re.findall(r'\bsub == "([\w-]+)"', inspect.getsource(m._cmd_ai)):
        if name not in ai:
            ai.append(name)
    return [
        ("`--format`", _format_choices(Path(root).joinpath("wpsecscan", "__main__.py"))),
        ("`wpsecscan emit`", sorted(m._EMIT_DISPATCH)),
        ("`wpsecscan push`", re.findall(r'^\s+"([\w-]+)":\s*\(', block, re.MULTILINE)),
        ("`wpsecscan ai`", ai),
    ]


def check_features(root: Path, facts: dict) -> list[str]:
    path = Path(root) / "FEATURES.md"
    have = path.read_text(encoding="utf-8").replace("\r\n", "\n") if path.is_file() else ""
    if have == render_features(root, facts):
        return _retired_in(have, "FEATURES.md", load_retired())
    return ["FEATURES.md: differs from what the code gives; run python scripts/claims-check.py --write"]


# ---------------------------------------------------------------------------
# scan examples
# ---------------------------------------------------------------------------
# While docs/known-limits.json holds this limit, a scan without --quiet writes
# no report on a normal WordPress site, so every example has to carry it. The
# rule ends by itself when the fault is repaired and the limit is taken out.
CRASH_LIMIT = "console-crash"
_SCAN_EXAMPLE = re.compile(
    r"""(?:(?<!verify-blob )\bwpsecscan(?:\.exe)?|\brun\.py)(?:[ \t]|\\\r?\n)+"""
    r"""(?:--?[a-z][\w-]*(?:[ =](?!https?:)[^-\s`"'<][^\s`]*)?(?:[ \t]|\\\r?\n)+)*"""  # options before the address
    r"""(?:["']?https?://|<url>|&lt;url|["']?\$\{*\s*[A-Za-z_.]+\s*\}|["']?\$[A-Z_]+|--file[ \t])(?:\\\r?\n|[^\n`])*"""
)
_QUIET = re.compile(r"\s(?:--quiet|--no-console|-q)\b")


def _scan_examples(path: Path, rel: str, limits: dict) -> list[str]:
    if not any(e.get("id") == CRASH_LIMIT for e in limits.get("limits", [])):
        return []
    text = path.read_text(encoding="utf-8", errors="replace")
    return [
        f"{rel}:{text.count(chr(10), 0, m.start()) + 1}: scan example without --quiet: {m.group(0)[:100]}"
        for m in _SCAN_EXAMPLE.finditer(text) if not _QUIET.search(re.split(r"\s#", m.group(0))[0])
    ]


# ---------------------------------------------------------------------------
# website checkout (optional, --site)
# ---------------------------------------------------------------------------
def _site_files(site: Path) -> list[Path]:
    files: list[Path] = []
    for folder in ("pages", "layouts", "components"):
        files += sorted(site.joinpath("src", folder).rglob("*.astro"))
    files += sorted(site.joinpath("src", "lib").glob("*.js"))
    files += sorted(site.joinpath("public", "schema").glob("*.json"))
    files += [site / "README.md", site.joinpath("scripts", "gen-llms.py")]
    files += [site.joinpath("public", n) for n in ("llms.txt", "llms-full.txt", "ai.txt", "manifest.webmanifest")]
    return [f for f in files if f.is_file()]


def check_site(root: Path, site: Path) -> list[str]:
    """Retired phrases and scan examples on the website, and its copy of the limits file."""
    out: list[str] = []
    phrases = load_retired()
    limits = load_limits(root)
    for f in _site_files(site):
        rel = f.relative_to(site).as_posix()
        out.extend("site " + p for p in _scan_retired(f, rel, phrases))
        out.extend("site " + p for p in _scan_examples(f, rel, limits))
        for lineno, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            for pat in DEAD_HOSTS:
                if re.search(pat, line, re.IGNORECASE):
                    out.append(f"site {rel}:{lineno}: forbidden phrase /{pat}/: {line.strip()[:120]}")
    copy = site / SITE_LIMITS_FILE
    if not copy.is_file() or json.loads(copy.read_text(encoding="utf-8")) != limits:
        out.append(f"site {SITE_LIMITS_FILE}: differs from {LIMITS_FILE}; run with --write")
    return out


def check(root, facts: dict | None = None, verified: list[int] | None = None) -> list[str]:
    """Return a list of mismatch strings (empty means every claim agrees)."""
    root = Path(root)
    facts = facts or compute_facts(root)
    counter = verified if verified is not None else [0]
    problems: list[str] = []
    phrases = load_retired()
    has_limits = (root / LIMITS_FILE).is_file()
    limits = load_limits(root) if has_limits else {}
    for f in _scan_files(root):
        rel = f.relative_to(root).as_posix()
        if has_limits and rel == "FEATURES.md":
            continue  # generated: compared as a whole in check_features
        problems.extend(_scan_text(f, rel, facts, counter))
        if f.name not in _HISTORICAL and f.name != "pyproject.toml":
            problems.extend(_scan_retired(f, rel, phrases))
            problems.extend(_scan_examples(f, rel, limits))
    for f in _dead_host_files(root):
        problems.extend(_scan_dead_hosts(f, f.relative_to(root).as_posix()))
    if has_limits:
        problems.extend(check_limits(root))
        problems.extend(check_features(root, facts))
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Compare the documents with the code.")
    ap.add_argument("root", nargs="?", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--write", action="store_true", help="write FEATURES.md and the website's limits file")
    ap.add_argument("--site", metavar="DIR", help="also check this checkout of the website")
    args = ap.parse_args(argv)
    root = Path(args.root)
    site = Path(args.site) if args.site else None
    facts = compute_facts(root)
    print("computed: " + ", ".join(f"{k}={v}" for k, v in facts.items()))
    if args.write:
        (root / "FEATURES.md").write_text(render_features(root, facts), encoding="utf-8", newline="\n")
        if site:
            text = (root / LIMITS_FILE).read_text(encoding="utf-8")
            (site / SITE_LIMITS_FILE).write_text(text, encoding="utf-8", newline="\n")
    verified = [0]
    problems = check(root, facts, verified)
    if site:
        problems.extend(check_site(root, site))
    if problems:
        for p in problems:
            print("MISMATCH " + p)
        print(f"FAIL: {len(problems)} mismatch(es), {verified[0]} claims verified")
        return 1
    print(f"OK: {verified[0]} claims verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
